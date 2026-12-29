"""asyncio client."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import time
from collections.abc import AsyncIterator, Iterator, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import replace
from typing import Any, Self, Unpack, cast

from wirehawk import _core
from wirehawk._runtime import LoopBridge
from wirehawk.exceptions import AddressBlockedError, ConnectError, ConnectTimeout, TotalTimeout
from wirehawk.http import URL, HeadersInput, QueryParams
from wirehawk.websocket import AsyncWebSocket, WebSocketConfig

from ._base import (
    USE_CLIENT_DEFAULT,
    AuthArg,
    Client,
    FollowArg,
    RequestKwargs,
    TimeoutArg,
    WebSocketOpen,
    ZoneGuard,
    check_signed,
)
from ._dns import system_resolver
from ._upload import Content, UploadBody
from .addresses import IPAddress, check_resolver_result, vet, vet_async
from .config import HTTPVersion
from .encoding import FilesInput
from .interceptor import NativeResponseLike, RequestInterceptor, _state
from .models import AsyncResponse, Request
from .resolver import NativeResolver

__all__ = ["AsyncClient"]


class AsyncClient(Client):
    """An asyncio HTTP client with connection pooling.

    Network I/O runs on native threads; results are delivered to the event
    loop in batches. Works with the default loop and with uvloop.

    >>> async with AsyncClient(http2=True) as client:
    ...     r = await client.get("https://example.com")
    """

    _is_async = True

    @staticmethod
    def default() -> AsyncClient:
        """Borrow the process-wide client used by ``wirehawk.aget()``.

        Wirehawk releases its connections at interpreter exit. Avoid changing shared headers, auth or cookies.
        """
        from .async_api import DefaultAsyncClient

        return DefaultAsyncClient.get()

    def _loop_bridge(self) -> LoopBridge:
        """The bridge to the running event loop (re-created when the loop changed)."""
        bridge = self._bridge
        if bridge is None or bridge.closed or bridge.loop is not asyncio.get_running_loop():
            bridge = self._bridge = LoopBridge.current()
            self._end_lost_handshakes()
        return bridge

    def _end_lost_handshakes(self) -> None:
        """An event loop that was closed tells nobody of a handshake that succeeds: end those WebSockets."""
        for bridge in list(self._handshakes):
            if bridge.closed:
                for handle in list(self._handshakes.pop(bridge, ())):
                    handle.discard()

    async def send(
        self,
        request: Request,
        *,
        stream: bool = False,
        auth: AuthArg = USE_CLIENT_DEFAULT,
        follow_redirects: FollowArg = USE_CLIENT_DEFAULT,
    ) -> AsyncResponse:
        """Send a prepared request, following redirects and auth challenges."""
        deadline = self._deadline(request)
        flow = self._begin_send(request, auth, follow_redirects)
        while True:
            outgoing = await self._signed(flow.outgoing, deadline) if flow.signed else flow.outgoing
            response = flow.advance(await self._send_single(outgoing, stream, deadline, flow.zones))
            if response is not None:
                return cast(AsyncResponse, response)  # the flow returns what _send_single produced

    async def _signed(self, outgoing: object, deadline: float | None) -> Request:
        """What an ``auth=`` function returned, awaited if it has to be, for ``Timeout.total`` at most."""
        if inspect.isawaitable(outgoing):
            try:
                async with asyncio.timeout(None if deadline is None else deadline - time.monotonic()) as scope:
                    outgoing = await outgoing
            except TimeoutError:
                if scope.expired():
                    raise TotalTimeout("total timeout") from None
                raise  # the function's own
        return check_signed(outgoing)

    async def _send_single(
        self, request: Request, stream: bool, deadline: float | None = None, zones: ZoneGuard | None = None
    ) -> AsyncResponse:
        """One exchange on the network (or with the installed interceptor), with connect retries.

        ``deadline`` (``Timeout.total``, as ``time.monotonic()``) bounds the
        exchange natively, and the retries and their backoff here.
        """
        self._check_not_closed()
        bridge = self._loop_bridge()
        interceptor = _state.active
        if interceptor is not None and not interceptor._intercepts(self, request):
            interceptor = None
        if interceptor is None:
            args = self._native_call(request, stream)
        else:
            request = self._intercepted_request(request)
            if isinstance(request.content, UploadBody):
                request.content.prepare(request.headers, self.config.file_chunk_size)
                data = b"".join([part async for part in request.content.async_chunks()])
                request = replace(request, content=data)
        native: NativeResponseLike
        backoff: Iterator[float] | None = None
        pin: list[str] | None = None
        last: ConnectError | None = None  # kept as the cause when the deadline ends the retries
        try:
            while True:
                start = time.perf_counter()
                try:
                    if deadline is not None:
                        remaining = self._remaining(deadline, last)
                    if interceptor is None:
                        if self._pinning or (zones is not None and zones.pins(request.url)):
                            pin, opts = await self._connect_to(self._pool_now(request), request.url, args[-1], deadline)
                            if zones is not None:
                                pin = zones.narrow(request.url, pin)
                            call = (*args[:-1], opts)
                            if deadline is not None:
                                call = self._with_total(call, self._remaining(deadline))
                            fut = bridge.loop.create_future()
                            # Chosen now, not before the lookup: others may have started since.
                            pool = self._pool_now(request, stream)
                            handle = pool.request(*call, bridge.native, fut, connect_to=pin)
                        else:
                            fut = bridge.loop.create_future()
                            call = args if deadline is None else self._with_total(args, remaining)
                            pool = self._pool_now(request, stream)
                            handle = pool.request(*call, bridge.native, fut)
                        try:
                            if isinstance(request.content, UploadBody):
                                upload = args[-2]
                                assert isinstance(upload, _core.Upload)
                                native = await request.content.exchange(upload, bridge, fut, deadline)
                            else:
                                native = await fut
                        except BaseException:
                            handle.cancel()  # abandon it on the wire and free its pool slot
                            raise
                        finally:
                            del fut  # it holds the error, whose traceback holds this frame
                    elif deadline is None:
                        self._check_not_closed()
                        native = await interceptor._send_async(self, request, stream)
                    else:
                        self._check_not_closed()
                        native = await self._intercept_with_deadline(interceptor, request, stream, remaining)
                    break
                except TotalTimeout as exc:
                    if last is not None and exc.__cause__ is None:
                        raise exc from last
                    raise
                except AddressBlockedError:
                    raise  # a policy decision: retrying cannot change it
                except ConnectError as exc:
                    if isinstance(request.content, UploadBody) and request.content.started:
                        raise
                    if backoff is None:
                        backoff = self._connect_backoff()
                    delay = next(backoff, None)
                    if delay is None:
                        raise
                    last = exc
                    if deadline is not None:
                        delay = min(delay, max(0.0, deadline - time.monotonic()))
                    if isinstance(request.content, UploadBody):
                        # A failed dial settles the native channel. The source
                        # has not been touched, so retry with a fresh channel.
                        request.content.used = False
                        args = self._native_call(request, stream)
                    await asyncio.sleep(delay)
        finally:
            del last  # its traceback, or that of its cause, holds this frame
        response = AsyncResponse(
            native, request, elapsed=time.perf_counter() - start, bridge=bridge, codec=self.config.json
        )
        self._store_cookies(response)
        if zones is not None:
            if interceptor is None:
                zones.answered(request.url, native.remote, pin)
            else:
                zones.mocked()
        return response

    async def _connect_to(
        self, pool: _core.Pool, url: URL, options: _core.RequestOptions, deadline: float | None = None
    ) -> tuple[list[str], _core.RequestOptions]:
        """Resolve ``url``'s host and vet the answer: the addresses to pin the connect to.

        Returns them with ``options`` charged for the lookup time. Mirrors
        ``SyncClient._connect_to``; only the waiting differs.
        """
        literal = self._literal(url)
        resolver = self.config.resolver
        started = time.monotonic()
        connect_deadline = started + options.connect_timeout
        end = connect_deadline if deadline is None else min(deadline, connect_deadline)
        if literal is not None:
            pin = await self._vet(url, literal, end, deadline, connect_deadline)
            self._check_lookup_deadline(url, deadline, connect_deadline)
            return pin, self._charge_lookup(url, options, time.monotonic() - started)
        try:
            if isinstance(resolver, NativeResolver):
                # Natively, bounded by the same deadline (queued for a lookup
                # slot or resolving): the earlier of connect and total.
                answer: object = self._dns_cache.get(url.host)
                if answer is None:
                    budget = end - time.monotonic()
                    if budget <= 0:
                        raise ConnectTimeout(f"timed out resolving {url.host}")
                    bridge = self._loop_bridge()
                    fut = bridge.loop.create_future()
                    asked_ns = time.monotonic_ns()
                    handle = pool.resolve(url.host, budget, bridge.native, fut)
                    try:
                        addresses, joined_age_ns = await fut
                    except asyncio.CancelledError:
                        handle.cancel()  # ends the lookup unless another request waits for it
                        raise
                    finally:
                        del fut
                    answer = self._native_answer(url, addresses, asked_ns - joined_age_ns)
            elif resolver is None:
                cache = self._dns_cache
                answer = cache.get(url.host)
                if answer is None:
                    claim = system_resolver.lookup(url.host)
                    fresh = await claim.wait_async(max(0.0, end - time.monotonic()))
                    cache.put(url.host, fresh, claim.started_ns)
                    answer = fresh
            else:
                answer = resolver(url.host, url.effective_port)
                if inspect.isawaitable(answer):
                    async with asyncio.timeout(end - time.monotonic()):
                        answer = await answer
        except TimeoutError as exc:  # before OSError: TimeoutError is one
            self._check_lookup_deadline(url, deadline, connect_deadline)
            if isinstance(exc, ConnectTimeout):
                raise  # the native resolver's own (it names the host)
            raise ConnectTimeout(f"timed out resolving {url.host}") from exc
        except OSError as exc:
            raise self._resolver_error(url, exc) from exc
        pin = await self._vet(url, check_resolver_result(url.host, answer), end, deadline, connect_deadline)
        self._check_lookup_deadline(url, deadline, connect_deadline)
        return pin, self._charge_lookup(url, options, time.monotonic() - started)

    async def _vet(
        self, url: URL, candidates: list[IPAddress], end: float, deadline: float | None, connect_deadline: float
    ) -> list[str]:
        """The addresses to pin the connect to. An ``async def`` filter has until ``end``."""
        address_filter = self.config.address_filter
        if address_filter is None:
            return vet(url.host, url.effective_port, candidates, None)
        try:
            async with asyncio.timeout(end - time.monotonic()):
                return await vet_async(url.host, url.effective_port, candidates, address_filter)
        except TimeoutError as exc:  # not the filter's own: that is an AddressBlockedError
            self._check_lookup_deadline(url, deadline, connect_deadline)
            raise ConnectTimeout(f"timed out resolving or checking {url.host}") from exc

    async def _intercept_with_deadline(
        self, interceptor: RequestInterceptor, request: Request, stream: bool, remaining: float
    ) -> NativeResponseLike:
        """An interceptor's (a mock's) answer, cancelled with :class:`TotalTimeout` after ``remaining`` seconds."""
        try:
            async with asyncio.timeout(remaining) as scope:
                return await interceptor._send_async(self, request, stream)
        except TimeoutError:
            if scope.expired():
                raise TotalTimeout("total timeout") from None
            raise  # the interceptor's own timeout

    async def request(
        self,
        method: str,
        url: str | URL,
        *,
        params: QueryParams = None,
        headers: HeadersInput = None,
        content: Content | None = None,
        data: Mapping[str, Any] | None = None,
        files: FilesInput | None = None,
        json: Any = None,
        cookies: Mapping[str, str] | None = None,
        auth: AuthArg = USE_CLIENT_DEFAULT,
        timeout: TimeoutArg = USE_CLIENT_DEFAULT,
        follow_redirects: FollowArg = USE_CLIENT_DEFAULT,
        http_version: HTTPVersion | None = None,
        fresh_connection: bool = False,
    ) -> AsyncResponse:
        """Build and send a request (the verb helpers take the same keyword arguments).

        ``fresh_connection=True`` opens a new connection for this request alone
        and closes it afterwards. A pooled connection may be one the server is
        just closing; a body that can be sent only once is then lost.
        """
        request = self.build_request(
            method,
            url,
            params=params,
            headers=headers,
            content=content,
            data=data,
            files=files,
            json=json,
            cookies=cookies,
            timeout=timeout,
            http_version=http_version,
            fresh_connection=fresh_connection,
        )
        return await self.send(request, auth=auth, follow_redirects=follow_redirects)

    @asynccontextmanager
    async def stream(
        self, method: str, url: str | URL, **kwargs: Unpack[RequestKwargs]
    ) -> AsyncIterator[AsyncResponse]:
        """Send a request and stream the response body (``async with client.stream(...) as r``)."""
        request = self._build_from(method, url, kwargs)
        response = await self.send(
            request,
            stream=True,
            auth=kwargs.get("auth", USE_CLIENT_DEFAULT),
            follow_redirects=kwargs.get("follow_redirects", USE_CLIENT_DEFAULT),
        )
        try:
            yield response
        finally:
            await response.close()

    # --------------------------------------------------------- verb helpers
    async def get(self, url: str | URL, **kwargs: Unpack[RequestKwargs]) -> AsyncResponse:
        return await self.request("GET", url, **kwargs)

    async def head(self, url: str | URL, **kwargs: Unpack[RequestKwargs]) -> AsyncResponse:
        return await self.request("HEAD", url, **kwargs)

    async def options(self, url: str | URL, **kwargs: Unpack[RequestKwargs]) -> AsyncResponse:
        return await self.request("OPTIONS", url, **kwargs)

    async def delete(self, url: str | URL, **kwargs: Unpack[RequestKwargs]) -> AsyncResponse:
        return await self.request("DELETE", url, **kwargs)

    async def post(self, url: str | URL, **kwargs: Unpack[RequestKwargs]) -> AsyncResponse:
        return await self.request("POST", url, **kwargs)

    async def put(self, url: str | URL, **kwargs: Unpack[RequestKwargs]) -> AsyncResponse:
        return await self.request("PUT", url, **kwargs)

    async def patch(self, url: str | URL, **kwargs: Unpack[RequestKwargs]) -> AsyncResponse:
        return await self.request("PATCH", url, **kwargs)

    # ------------------------------------------------------------ websocket
    async def websocket(
        self,
        url: str | URL,
        *,
        headers: HeadersInput = None,
        subprotocols: Sequence[str] = (),
        config: WebSocketConfig | None = None,
        timeout: TimeoutArg = USE_CLIENT_DEFAULT,
    ) -> AsyncWebSocket:
        """Open a WebSocket (``ws://`` / ``wss://``, or an http(s) URL)."""
        ws, _response = await self._connect_websocket(self._websocket_open(url, headers, subprotocols, config, timeout))
        return ws

    async def _connect_websocket(self, handshake: WebSocketOpen) -> tuple[AsyncWebSocket, _core.Response]:
        bridge = self._loop_bridge()
        self._end_lost_handshakes()  # also those of another loop than the last one
        if self._pinning:
            pin, opts = await self._connect_to(handshake.pool, handshake.url, handshake.options)
            fut = bridge.loop.create_future()
            handle = handshake.pool.websocket(
                *handshake.with_options(opts), bridge.native, fut, connect_to=pin, forward=handshake.forward
            )
        else:
            fut = bridge.loop.create_future()
            handle = handshake.pool.websocket(*handshake.native_args, bridge.native, fut, forward=handshake.forward)
        ongoing = self._handshakes.setdefault(bridge, set())
        ongoing.add(handle)
        try:
            native_ws, response, protocol, extensions = await fut
        except (asyncio.CancelledError, GeneratorExit):  # GeneratorExit: the coroutine is closed
            # The handshake may just have succeeded: then nobody else ends the session.
            handle.discard()
            with contextlib.suppress(RuntimeError):  # the event loop is closed
                fut.cancel()  # nobody asks it for the error
            raise
        finally:
            ongoing.discard(handle)
            del fut
        self._check_upgrade(response)
        handshake.check_subprotocol(native_ws, protocol)
        ws = AsyncWebSocket(native_ws, bridge, subprotocol=protocol, extensions=extensions, codec=self.config.json)
        self._register_socket(ws)
        return ws, response

    # ------------------------------------------------------------ lifecycle
    async def _close_socket(self, ws: AsyncWebSocket) -> None:
        if ws.closed:
            return
        # A client may be reused between asyncio.run() calls. The original
        # event loop may already have shut down by the time close() runs.
        ws._bridge = self._loop_bridge()
        try:
            await ws.close(1001)
        except BaseException:
            ws.abort()
            raise

    async def close(self) -> None:
        """Close this client and any owned pools without blocking the event loop.

        The ``asyncio`` form of :meth:`SyncClient.close() <wirehawk.client.SyncClient.close>`;
        ``async with AsyncClient() as client:`` calls it on exit.
        """
        self._check_lifetime_control()
        self._end_lost_handshakes()
        groups = self._detach_pools()
        try:
            sockets = self._take_sockets()
            if sockets:
                results = await asyncio.gather(
                    *(self._close_socket(ws) for ws in sockets if isinstance(ws, AsyncWebSocket)),
                    return_exceptions=True,
                )
                for result in results:
                    if isinstance(result, BaseException):
                        raise result
        finally:
            if groups:
                await asyncio.gather(*(group.close_async() for group in groups))

    async def __aenter__(self) -> Self:
        self._check_lifetime_control()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()
