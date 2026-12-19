"""Blocking client (requests-style)."""

from __future__ import annotations

import time
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from typing import Any

from wirehawk.exceptions import ConnectError
from wirehawk.http import URL, Headers, HeadersInput, QueryParams
from wirehawk.websocket import SyncWebSocket, WebSocketConfig

from ._base import _REDIRECT_CODES, USE_CLIENT_DEFAULT, AuthInput, BaseClient, UseClientDefault
from .auth import NoAuth
from .config import HTTPVersion, Timeout
from .encoding import FilesInput
from .interceptor import RequestInterceptor, _state
from .models import Request, Response

__all__ = ["Client"]

TimeoutArg = Timeout | float | None | UseClientDefault
AuthArg = AuthInput | UseClientDefault
FollowArg = bool | UseClientDefault


class Client(BaseClient):
    """A blocking HTTP client with connection pooling.

    Safe to share between threads. The GIL is released while waiting for
    the network, so threads issue requests truly concurrently.

    >>> with Client(base_url="https://api.example.com", http2=True) as client:
    ...     r = client.get("/users", params={"page": 2})
    ...     r.raise_for_status()
    ...     users = r.json()
    """

    # ------------------------------------------------------------- sending
    def send(
        self,
        request: Request,
        *,
        stream: bool = False,
        auth: AuthArg = USE_CLIENT_DEFAULT,
        follow_redirects: FollowArg = USE_CLIENT_DEFAULT,
    ) -> Response:
        """Send a prepared request, following redirects and auth challenges."""
        auth_obj = self._effective_auth(auth)
        flow = self._flow(request, auth_obj, self._resolve_redirects(follow_redirects))
        outgoing = next(flow)
        previous: Response | None = None
        if type(auth_obj) is NoAuth:
            # Fast path: one exchange unless the response is a redirect.
            response = self._send_single(outgoing, stream)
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
            response = self._send_single(outgoing, stream)
            try:
                outgoing = flow.send(response)
            except StopIteration as done:
                return done.value  # type: ignore[no-any-return]
            previous = response

    def _send_single(self, request: Request, stream: bool) -> Response:
        if self._closed:
            raise RuntimeError("client is closed")
        interceptor = _state.active
        if interceptor is not None and interceptor.intercepts(self, request):
            return self._send_intercepted(interceptor, request, stream)
        pool = self._pool_for(request.url)
        args = self._native_call(request, stream)
        attempts = self.config.retries.connect_retries
        delay = self.config.retries.backoff_factor
        while True:
            start = time.perf_counter()
            try:
                native = pool.request_sync(*args)
                break
            except ConnectError:
                if attempts <= 0:
                    raise
                attempts -= 1
                time.sleep(delay)
                delay *= 2
        response = Response(native, request, elapsed=time.perf_counter() - start, codec=self.config.json)
        self._store_cookies(response)
        return response

    def _send_intercepted(self, interceptor: RequestInterceptor, request: Request, stream: bool) -> Response:
        """Like the network path, but the response comes from ``interceptor`` (see :mod:`.interceptor`)."""
        self._wire_headers(request)
        attempts = self.config.retries.connect_retries
        delay = self.config.retries.backoff_factor
        while True:
            start = time.perf_counter()
            try:
                native = interceptor.send_sync(self, request, stream)
                break
            except ConnectError:
                if attempts <= 0:
                    raise
                attempts -= 1
                time.sleep(delay)
                delay *= 2
        response = Response(native, request, elapsed=time.perf_counter() - start, codec=self.config.json)
        self._store_cookies(response)
        return response

    def request(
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
        return self.send(request, auth=auth, follow_redirects=follow_redirects)

    @contextmanager
    def stream(self, method: str, url: str | URL, **kwargs: Any) -> Iterator[Response]:
        """Send a request and stream the response body.

        >>> with client.stream("GET", url) as r:
        ...     for chunk in r.iter_bytes():
        ...         ...
        """
        auth = kwargs.pop("auth", USE_CLIENT_DEFAULT)
        follow = kwargs.pop("follow_redirects", USE_CLIENT_DEFAULT)
        request = self.build_request(method, url, **kwargs)
        response = self.send(request, stream=True, auth=auth, follow_redirects=follow)
        try:
            yield response
        finally:
            response.close()

    # --------------------------------------------------------- verb helpers
    def get(self, url: str | URL, **kwargs: Any) -> Response:
        return self.request("GET", url, **kwargs)

    def head(self, url: str | URL, **kwargs: Any) -> Response:
        return self.request("HEAD", url, **kwargs)

    def options(self, url: str | URL, **kwargs: Any) -> Response:
        return self.request("OPTIONS", url, **kwargs)

    def delete(self, url: str | URL, **kwargs: Any) -> Response:
        return self.request("DELETE", url, **kwargs)

    def post(self, url: str | URL, **kwargs: Any) -> Response:
        return self.request("POST", url, **kwargs)

    def put(self, url: str | URL, **kwargs: Any) -> Response:
        return self.request("PUT", url, **kwargs)

    def patch(self, url: str | URL, **kwargs: Any) -> Response:
        return self.request("PATCH", url, **kwargs)

    # ------------------------------------------------------------ websocket
    def websocket(
        self,
        url: str | URL,
        *,
        headers: HeadersInput = None,
        subprotocols: Sequence[str] = (),
        config: WebSocketConfig | None = None,
        timeout: TimeoutArg = USE_CLIENT_DEFAULT,
    ) -> SyncWebSocket:
        """Open a WebSocket (``ws://`` / ``wss://``, or an http(s) URL)."""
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
        ws_cfg = config or self.config.websocket
        native_ws, _response, protocol, extensions = pool.websocket_sync(
            target.scheme,
            target.host,
            target.effective_port,
            target.target,
            self._wire_headers(req),
            self._options(req, False),
            ws_cfg.to_native(),
        )
        if subprotocols and protocol and protocol not in subprotocols:
            native_ws.abort()
            raise ConnectError(f"server selected unexpected subprotocol {protocol!r}")
        return SyncWebSocket(native_ws, subprotocol=protocol, extensions=extensions, codec=self.config.json)

    # ------------------------------------------------------------ lifecycle
    def close(self) -> None:
        self._close_pools()

    def __enter__(self) -> Client:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            if not self._closed:
                self._close_pools()
        except Exception:
            pass
