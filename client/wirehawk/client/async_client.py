"""asyncio client."""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager
from typing import Any

from wirehawk._runtime import LoopBridge
from wirehawk.exceptions import ConnectError
from wirehawk.http import URL, Headers, HeadersInput, QueryParams
from wirehawk.websocket import AsyncWebSocket, WebSocketConfig

from ._base import _REDIRECT_CODES, USE_CLIENT_DEFAULT, AuthInput, BaseClient, UseClientDefault
from .auth import NoAuth
from .config import HTTPVersion, Timeout
from .encoding import FilesInput
from .interceptor import RequestInterceptor, _state
from .models import Request, Response

__all__ = ["AsyncClient"]

TimeoutArg = Timeout | float | None | UseClientDefault
AuthArg = AuthInput | UseClientDefault
FollowArg = bool | UseClientDefault


class AsyncClient(BaseClient):
    """An asyncio HTTP client with connection pooling.

    Network I/O runs on native threads; results are delivered to the event
    loop in batches. Works with the default loop and with uvloop.

    >>> async with AsyncClient(http2=True) as client:
    ...     r = await client.get("https://example.com")
    """

    async def send(
        self,
        request: Request,
        *,
        stream: bool = False,
        auth: AuthArg = USE_CLIENT_DEFAULT,
        follow_redirects: FollowArg = USE_CLIENT_DEFAULT,
    ) -> Response:
        auth_obj = self._effective_auth(auth)
        flow = self._flow(request, auth_obj, self._resolve_redirects(follow_redirects))
        outgoing = next(flow)
        previous: Response | None = None
        if type(auth_obj) is NoAuth:
            # Fast path: one exchange unless the response is a redirect.
            response = await self._send_single(outgoing, stream)
            if response.status_code not in _REDIRECT_CODES:
                flow.close()
                response.history = []
                return response
            try:
                outgoing = flow.send(response)
            except StopIteration as done:
                return done.value  # type: ignore[no-any-return]
            previous = response
        while True:
            if previous is not None:
                previous.close()
            response = await self._send_single(outgoing, stream)
            try:
                outgoing = flow.send(response)
            except StopIteration as done:
                return done.value  # type: ignore[no-any-return]
            previous = response

    async def _send_single(self, request: Request, stream: bool) -> Response:
        if self._closed:
            raise RuntimeError("client is closed")
        interceptor = _state.active
        if interceptor is not None and interceptor.intercepts(self, request):
            return await self._send_intercepted(interceptor, request, stream)
        bridge = self._bridge
        if bridge is None or bridge.closed or bridge.loop is not asyncio.get_running_loop():
            bridge = self._bridge = LoopBridge.current()
        pool = self._pool_for(request.url)
        args = self._native_call(request, stream)
        attempts = self.config.retries.connect_retries
        delay = self.config.retries.backoff_factor
        while True:
            start = time.perf_counter()
            fut = bridge.loop.create_future()
            pool.request(*args, bridge.native, fut)
            try:
                native = await fut
                break
            except ConnectError:
                if attempts <= 0:
                    raise
                attempts -= 1
                await asyncio.sleep(delay)
                delay *= 2
        response = Response(native, request, elapsed=time.perf_counter() - start, codec=self.config.json, bridge=bridge)
        self._store_cookies(response)
        return response

    async def _send_intercepted(self, interceptor: RequestInterceptor, request: Request, stream: bool) -> Response:
        """Like the network path, but the response comes from ``interceptor`` (see :mod:`.interceptor`)."""
        bridge = self._bridge
        if bridge is None or bridge.closed or bridge.loop is not asyncio.get_running_loop():
            bridge = self._bridge = LoopBridge.current()
        self._wire_headers(request)
        attempts = self.config.retries.connect_retries
        delay = self.config.retries.backoff_factor
        while True:
            start = time.perf_counter()
            try:
                native = await interceptor.send_async(self, request, stream)
                break
            except ConnectError:
                if attempts <= 0:
                    raise
                attempts -= 1
                await asyncio.sleep(delay)
                delay *= 2
        response = Response(native, request, elapsed=time.perf_counter() - start, codec=self.config.json, bridge=bridge)
        self._store_cookies(response)
        return response

    async def request(
        self,
        method: str,
        url: str | URL,
        *,
        params: QueryParams = None,
        headers: HeadersInput = None,
        content: bytes | str | None = None,
        data: Mapping[str, Any] | None = None,
        files: FilesInput | None = None,
        json: Any = None,
        cookies: Mapping[str, str] | None = None,
        auth: AuthArg = USE_CLIENT_DEFAULT,
        timeout: TimeoutArg = USE_CLIENT_DEFAULT,
        follow_redirects: FollowArg = USE_CLIENT_DEFAULT,
        http_version: HTTPVersion | None = None,
    ) -> Response:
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
        )
        return await self.send(request, auth=auth, follow_redirects=follow_redirects)

    @asynccontextmanager
    async def stream(self, method: str, url: str | URL, **kwargs: Any) -> AsyncIterator[Response]:
        auth = kwargs.pop("auth", USE_CLIENT_DEFAULT)
        follow = kwargs.pop("follow_redirects", USE_CLIENT_DEFAULT)
        request = self.build_request(method, url, **kwargs)
        response = await self.send(request, stream=True, auth=auth, follow_redirects=follow)
        try:
            yield response
        finally:
            response.close()

    async def get(self, url: str | URL, **kwargs: Any) -> Response:
        return await self.request("GET", url, **kwargs)

    async def head(self, url: str | URL, **kwargs: Any) -> Response:
        return await self.request("HEAD", url, **kwargs)

    async def options(self, url: str | URL, **kwargs: Any) -> Response:
        return await self.request("OPTIONS", url, **kwargs)

    async def delete(self, url: str | URL, **kwargs: Any) -> Response:
        return await self.request("DELETE", url, **kwargs)

    async def post(self, url: str | URL, **kwargs: Any) -> Response:
        return await self.request("POST", url, **kwargs)

    async def put(self, url: str | URL, **kwargs: Any) -> Response:
        return await self.request("PUT", url, **kwargs)

    async def patch(self, url: str | URL, **kwargs: Any) -> Response:
        return await self.request("PATCH", url, **kwargs)

    async def websocket(
        self,
        url: str | URL,
        *,
        headers: HeadersInput = None,
        subprotocols: Sequence[str] = (),
        config: WebSocketConfig | None = None,
        timeout: TimeoutArg = USE_CLIENT_DEFAULT,
    ) -> AsyncWebSocket:
        target = self._ws_target(url)
        hdrs = Headers(self.headers)
        for name in ("accept-encoding", "accept"):
            hdrs.pop(name, None)
        if headers is not None:
            hdrs.update(headers)
        if subprotocols:
            hdrs["Sec-WebSocket-Protocol"] = ", ".join(subprotocols)
        http_url = URL.parse(str(target).replace("ws", "http", 1))
        req_timeout = None if isinstance(timeout, UseClientDefault) else Timeout.of(timeout)
        req = Request("GET", http_url, hdrs, timeout=req_timeout)
        pool = self._pool_for(http_url)
        bridge = self._bridge
        if bridge is None or bridge.closed or bridge.loop is not asyncio.get_running_loop():
            bridge = self._bridge = LoopBridge.current()
        ws_cfg = config or self.config.websocket
        fut = bridge.loop.create_future()
        pool.websocket(
            target.scheme,
            target.host,
            target.effective_port,
            target.target,
            self._wire_headers(req),
            self._options(req, False),
            ws_cfg.to_native(),
            bridge.native,
            fut,
        )
        native_ws, _response, protocol, extensions = await fut
        if subprotocols and protocol and protocol not in subprotocols:
            native_ws.abort()
            raise ConnectError(f"server selected unexpected subprotocol {protocol!r}")
        return AsyncWebSocket(native_ws, bridge, subprotocol=protocol, extensions=extensions, codec=self.config.json)

    async def aclose(self) -> None:
        self._close_pools()

    async def __aenter__(self) -> AsyncClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    def __del__(self) -> None:
        try:
            if not self._closed:
                self._close_pools()
        except Exception:
            pass
