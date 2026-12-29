"""Blocking client (requests-style)."""

from __future__ import annotations

import inspect
import time
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import replace
from typing import TYPE_CHECKING, Any, Self, Unpack, cast

from wirehawk import _core
from wirehawk.exceptions import AddressBlockedError, ConnectError, ConnectTimeout, TotalTimeout
from wirehawk.http import URL, HeadersInput, QueryParams
from wirehawk.websocket import SyncWebSocket, WebSocketConfig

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
from .addresses import check_resolver_result, vet
from .config import HTTPVersion
from .encoding import FilesInput
from .interceptor import _state
from .models import Request, SyncResponse
from .resolver import NativeResolver

if TYPE_CHECKING:
    from .interceptor import NativeResponseLike

__all__ = ["SyncClient"]


class SyncClient(Client):
    """A blocking HTTP client with connection pooling.

    Safe to share between threads. The GIL is released while waiting for
    the network, so threads issue requests truly concurrently.

    >>> with SyncClient(base_url="https://api.example.com", http2=True) as client:
    ...     r = client.get("/users", params={"page": 2})
    ...     r.raise_for_status()
    ...     users = r.json()
    """

    _is_async = False

    @staticmethod
    def default() -> SyncClient:
        """Borrow the process-wide client used by ``wirehawk.get()``.

        Wirehawk releases its connections at interpreter exit. Avoid changing shared headers, auth or cookies.
        """
        from .api import DefaultClient

        return DefaultClient.get()

    # ------------------------------------------------------------- sending
    def send(
        self,
        request: Request,
        *,
        stream: bool = False,
        auth: AuthArg = USE_CLIENT_DEFAULT,
        follow_redirects: FollowArg = USE_CLIENT_DEFAULT,
    ) -> SyncResponse:
        """Send a prepared request, following redirects and auth challenges."""
        deadline = self._deadline(request)
        flow = self._begin_send(request, auth, follow_redirects)
        while True:
            outgoing = check_signed(flow.outgoing) if flow.signed else flow.outgoing
            response = flow.advance(self._send_single(outgoing, stream, deadline, flow.zones))
            if response is not None:
                return cast(SyncResponse, response)  # the flow returns what _send_single produced

    def _send_single(
        self, request: Request, stream: bool, deadline: float | None = None, zones: ZoneGuard | None = None
    ) -> SyncResponse:
        """One exchange on the network (or with the installed interceptor), with connect retries.

        ``deadline`` (``Timeout.total``, as ``time.monotonic()``) bounds the
        exchange natively, and the retries and their backoff here. A blocking
        interceptor (a mock) cannot be interrupted: past the deadline its
        answer is replaced by :class:`~wirehawk.TotalTimeout` once it returns.
        """
        self._check_not_closed()
        if isinstance(request.content, UploadBody):
            request.content.check_sync()
        interceptor = _state.active
        if interceptor is not None and not interceptor._intercepts(self, request):
            interceptor = None
        if interceptor is None:
            args = self._native_call(request, stream)
            if isinstance(request.content, UploadBody):
                upload = args[-2]
                assert isinstance(upload, _core.Upload)
                chunks = request.content.chunks()
                upload.set_iterator(chunks)
        else:
            request = self._intercepted_request(request)
            if isinstance(request.content, UploadBody):
                request.content.prepare(request.headers, self.config.file_chunk_size)
                data = b"".join(request.content.chunks())
                request = replace(request, content=data)
        backoff: Iterator[float] | None = None
        native: NativeResponseLike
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
                            pin, opts = self._connect_to(self._pool_now(request), request.url, args[-1], deadline)
                            if zones is not None:
                                pin = zones.narrow(request.url, pin)
                            call = (*args[:-1], opts)
                            if deadline is not None:
                                call = self._with_total(call, self._remaining(deadline))
                            # Chosen now, not before the lookup: others may have started since.
                            pool = self._pool_now(request, stream)
                            native = pool.request_sync(*call, connect_to=pin)
                        else:
                            call = args if deadline is None else self._with_total(args, remaining)
                            pool = self._pool_now(request, stream)
                            native = pool.request_sync(*call)
                        if isinstance(request.content, UploadBody) and request.content.remaining == 0:
                            next(chunks, None)  # check for excess data even if the peer already answered
                    else:
                        self._check_not_closed()
                        native = interceptor._send_sync(self, request, stream)
                        if deadline is not None:
                            self._remaining(deadline)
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
                        upload = args[-2]
                        assert isinstance(upload, _core.Upload)
                        upload.set_iterator(chunks)
                    time.sleep(delay)
                finally:
                    if isinstance(request.content, UploadBody) and request.content.started:
                        chunks.close()
        finally:
            del last  # its traceback, or that of its cause, holds this frame
        response = SyncResponse(native, request, elapsed=time.perf_counter() - start, codec=self.config.json)
        self._store_cookies(response)
        if zones is not None:
            if interceptor is None:
                zones.answered(request.url, native.remote, pin)
            else:
                zones.mocked()
        return response

    def _connect_to(
        self, pool: _core.Pool, url: URL, options: _core.RequestOptions, deadline: float | None = None
    ) -> tuple[list[str], _core.RequestOptions]:
        """Resolve ``url``'s host and vet the answer: the addresses to pin the connect to.

        Returns them with ``options`` charged for the lookup time. Mirrors
        ``AsyncClient._connect_to``; only the waiting differs.
        """
        literal = self._literal(url)
        resolver = self.config.resolver
        started = time.monotonic()
        connect_deadline = started + options.connect_timeout
        end = connect_deadline if deadline is None else min(deadline, connect_deadline)
        if literal is not None:
            pin = vet(url.host, url.effective_port, literal, self.config.address_filter)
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
                    asked_ns = time.monotonic_ns()
                    addresses, joined_age_ns = pool.resolve_sync(url.host, budget)
                    answer = self._native_answer(url, addresses, asked_ns - joined_age_ns)
            elif resolver is None:
                cache = self._dns_cache
                answer = cache.get(url.host)
                if answer is None:
                    claim = system_resolver.lookup(url.host)
                    fresh = claim.wait(max(0.0, end - time.monotonic()))
                    cache.put(url.host, fresh, claim.started_ns)
                    answer = fresh
            else:
                answer = resolver(url.host, url.effective_port)
                if inspect.isawaitable(answer):  # refused at construction for coroutine functions
                    if inspect.iscoroutine(answer):
                        answer.close()
                    raise TypeError("an async resolver needs AsyncClient; SyncClient calls it synchronously")
        except TimeoutError as exc:  # before OSError: TimeoutError is one
            self._check_lookup_deadline(url, deadline, connect_deadline)
            if isinstance(exc, ConnectTimeout):
                raise  # the native resolver's own (it names the host)
            raise ConnectTimeout(f"timed out resolving {url.host}") from exc
        except OSError as exc:
            raise self._resolver_error(url, exc) from exc
        candidates = check_resolver_result(url.host, answer)
        pin = vet(url.host, url.effective_port, candidates, self.config.address_filter)
        self._check_lookup_deadline(url, deadline, connect_deadline)
        return pin, self._charge_lookup(url, options, time.monotonic() - started)

    def request(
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
    ) -> SyncResponse:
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
        return self.send(request, auth=auth, follow_redirects=follow_redirects)

    @contextmanager
    def stream(self, method: str, url: str | URL, **kwargs: Unpack[RequestKwargs]) -> Iterator[SyncResponse]:
        """Send a request and stream the response body.

        >>> with client.stream("GET", url) as r:
        ...     for chunk in r.iter_bytes():
        ...         ...
        """
        request = self._build_from(method, url, kwargs)
        response = self.send(
            request,
            stream=True,
            auth=kwargs.get("auth", USE_CLIENT_DEFAULT),
            follow_redirects=kwargs.get("follow_redirects", USE_CLIENT_DEFAULT),
        )
        try:
            yield response
        finally:
            response.close()

    # --------------------------------------------------------- verb helpers
    def get(self, url: str | URL, **kwargs: Unpack[RequestKwargs]) -> SyncResponse:
        return self.request("GET", url, **kwargs)

    def head(self, url: str | URL, **kwargs: Unpack[RequestKwargs]) -> SyncResponse:
        return self.request("HEAD", url, **kwargs)

    def options(self, url: str | URL, **kwargs: Unpack[RequestKwargs]) -> SyncResponse:
        return self.request("OPTIONS", url, **kwargs)

    def delete(self, url: str | URL, **kwargs: Unpack[RequestKwargs]) -> SyncResponse:
        return self.request("DELETE", url, **kwargs)

    def post(self, url: str | URL, **kwargs: Unpack[RequestKwargs]) -> SyncResponse:
        return self.request("POST", url, **kwargs)

    def put(self, url: str | URL, **kwargs: Unpack[RequestKwargs]) -> SyncResponse:
        return self.request("PUT", url, **kwargs)

    def patch(self, url: str | URL, **kwargs: Unpack[RequestKwargs]) -> SyncResponse:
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
        ws, _response = self._connect_websocket(self._websocket_open(url, headers, subprotocols, config, timeout))
        return ws

    def _connect_websocket(self, handshake: WebSocketOpen) -> tuple[SyncWebSocket, _core.Response]:
        if self._pinning:
            pin, opts = self._connect_to(handshake.pool, handshake.url, handshake.options)
            result = handshake.pool.websocket_sync(
                *handshake.with_options(opts), connect_to=pin, forward=handshake.forward
            )
        else:
            result = handshake.pool.websocket_sync(*handshake.native_args, forward=handshake.forward)
        native_ws, response, protocol, extensions = result
        self._check_upgrade(response)
        handshake.check_subprotocol(native_ws, protocol)
        ws = SyncWebSocket(native_ws, subprotocol=protocol, extensions=extensions, codec=self.config.json)
        self._register_socket(ws)
        return ws, response

    # ------------------------------------------------------------ lifecycle
    def close(self) -> None:
        self._check_lifetime_control()
        groups = self._detach_pools()
        try:
            error = None
            for ws in self._take_sockets():
                assert isinstance(ws, SyncWebSocket)
                try:
                    ws.close(1001)
                except Exception as exc:
                    ws.abort()
                    error = exc
            if error is not None:
                raise error
        finally:
            for group in groups:
                group.close_sync()

    def __enter__(self) -> Self:
        self._check_lifetime_control()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
