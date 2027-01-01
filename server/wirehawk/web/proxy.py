"""Passing a request on to another server: :class:`ProxyResponse`."""

from __future__ import annotations

import asyncio
import contextvars
import functools
import inspect
import logging
import re
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass
from types import EllipsisType
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import quote

from wirehawk import _core
from wirehawk.exceptions import (
    ConnectionClosedError,
    InvalidRequestError,
    PayloadTooLargeError,
    ReadTimeout,
    TimeoutException,
    WebSocketHandshakeError,
    WebSocketLimitError,
    WirehawkError,
)
from wirehawk.http import URL, Headers, HeadersInput
from wirehawk.http.url import _escape_target
from wirehawk.websocket import AsyncWebSocket, SyncWebSocket, WebSocket, WebSocketConfig

from ._fields import is_token, valid_field_value, valid_reason
from ._forwarded import peer_ip
from .context import take_over
from .exceptions import (
    HTTPBadGateway,
    HTTPBadRequest,
    HTTPGatewayTimeout,
    HTTPNotImplemented,
    HTTPRequestEntityTooLarge,
    HTTPRequestTimeout,
    HTTPServiceUnavailable,
)
from .request import AsyncRequest, Request, SyncRequest, _decode_path
from .response import StreamResponse
from .websocket import WebSocketHandshake

if TYPE_CHECKING:
    from wirehawk.client import AsyncClient, Client, SyncClient, Timeout
    from wirehawk.client._base import WebSocketOpen
    from wirehawk.client.models import Response as ClientResponse
    from wirehawk.client.models import SyncResponse, _ForwardRequest

    from ._channel import HeaderList

__all__ = ["ProxyCredentials", "ProxyResponse"]

log = logging.getLogger("wirehawk.web")

#: Fields of one connection, not of the message (RFC 9110 7.6.1), besides those ``Connection`` names.
_HOP_BY_HOP = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)
#: Set anew for the upstream, or about this connection. ``Forwarded`` would
#: contradict the ``X-Forwarded-*`` fields, which are the ones extended here.
_REQUEST_DROPPED = _HOP_BY_HOP | {
    "content-length",
    "expect",
    "forwarded",
    "host",
    "http2-settings",
    "proxy-authorization",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
}
_RESPONSE_DROPPED = _HOP_BY_HOP | {"alt-svc", "proxy-authenticate"}
#: About an ``Authorization`` header that the upstream never gets.
_CHALLENGES = frozenset({"authentication-info", "www-authenticate"})
#: What frames the message: never the application's to set.
_FRAMING = _HOP_BY_HOP | {"content-length"}

#: The client keeps this much of the body of a refused WebSocket handshake.
_REFUSAL_CAP = 16 * 1024

#: "/" as it stands in a raw path, encoded or not: each is one "/" in the decoded path.
_RAW_SLASH = re.compile(r"/|%2[Ff]")
#: RFC 3986 pchar and "/", which need no encoding in a path.
_PATH_SAFE = "/:@!$&'()*+,;=~"


def _dot_segment() -> re.Pattern[str]:
    """Matches a path, percent-encoded, with a segment some server takes for "." or "..".

    "\\" separates for some, and others ignore ";parameters", trim blanks at a segment's end or cut
    the path at a NUL. Some decode overlong UTF-8: an ASCII character in two to six bytes. Of these
    some look only at the low bits of the last byte, so that it can be ASCII itself. Each spelling is
    an alternative of its own: whichever way a server reads the bytes, no reading hides another.

    Not covered: a last byte that is an ASCII letter or at sign and up, or a lead byte ("%c0n", "%c0%ee").
    Only a decoder that masks it reads a dot there, and in Latin-1 and GBK these are names.
    """
    low = "%(?:c0|e0%80|f0%80%80|f8%80%80%80|fc%80%80%80%80)"  # what comes before the last byte, up to "?"
    high = "%(?:c1|e0%81|f0%80%81|f8%80%80%81|fc%80%80%80%81)"  # from "@" on
    dot = rf"(?:\.|%2e|{low}%ae)"
    loose_dot = rf"(?:{dot}|{low}(?:\.|%2e))"  # a single one is left alone: "\xc0." is a name in Latin-1
    separator = rf"(?:/|%2f|\\|%5c|{low}(?:%af|%2f|/)|{high}(?:%9c|%1c|%5c|\\))"
    blank = rf"(?:(?:{low})?%(?:0[1-9a-f]|1[0-9a-f]|20)|{low}%(?:8[1-9a-f]|9[0-9a-f]|a0))"
    end = rf"(?:{separator}|(?:{low})?(?:;|%3b|%00)|{low}%(?:bb|80)|\Z)"
    return re.compile(rf"(?:^|{separator})(?:{dot}|{loose_dot}{{2}}){blank}*(?={end})", re.IGNORECASE)


_DOT_SEGMENT = _dot_segment()


@functools.lru_cache(maxsize=1024)
def _key(name: str) -> str:
    """A field name to compare by. CGI and WSGI servers read ``X_User`` as ``X-User``."""
    return name.lower().replace("_", "-")


def _connection_options(items: HeaderList) -> set[str]:
    """The fields ``Connection`` declares to be about this connection only."""
    return {
        _key(token.strip(" \t")) for name, value in items if _key(name) == "connection" for token in value.split(",")
    }


@functools.cache
def _client_type() -> type:
    try:
        from wirehawk.client import Client
    except ImportError as exc:  # the server package alone
        raise RuntimeError("ProxyResponse needs the client: install wirehawk-client") from exc
    return Client


def _header_name(name: object, what: str) -> str:
    if not is_token(name):
        raise ValueError(f"{what} has an invalid header name: {name!r}")
    return cast(str, name)


def _cookie_names(what: str, names: object) -> frozenset[str]:
    if isinstance(names, (str, bytes)) or not isinstance(names, Collection):
        raise TypeError(f"{what} must be a collection of cookie names, not {type(names).__name__}")
    for name in names:
        if not isinstance(name, str):
            raise TypeError(f"{what}: expected a string, got {type(name).__name__}")
        # Not only tokens: browsers and many applications take more.
        if not name or name != name.strip() or not name.isascii() or not name.isprintable() or {*"=;"} & {*name}:
            raise ValueError(f"{what} has an invalid cookie name: {name!r}")
    return frozenset(names)


@dataclass(frozen=True, slots=True, kw_only=True)
class ProxyCredentials:
    """The logins and cookies that a :class:`ProxyResponse` passes on; by default none.

    * ``authorization``: pass the client's ``Authorization`` header to the upstream, and its
      ``WWW-Authenticate`` and ``Authentication-Info`` headers to the client.
    * ``request_cookies``: names of the client's cookies to send to the upstream.
    * ``response_cookies``: names of the cookies the upstream may set at the client.

    Names are compared exactly, case included. ``Clear-Site-Data`` of the upstream is never passed
    on: it would delete the cookies of the whole host.
    """

    authorization: bool = False
    request_cookies: Collection[str] = ()
    response_cookies: Collection[str] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.authorization, bool):
            raise TypeError(f"authorization must be a bool, not {type(self.authorization).__name__}")
        object.__setattr__(self, "request_cookies", _cookie_names("request_cookies", self.request_cookies))
        object.__setattr__(self, "response_cookies", _cookie_names("response_cookies", self.response_cookies))

    def _to_upstream(self, items: list[tuple[str, str]]) -> list[tuple[str, str]]:
        """The client's headers without what the upstream must not see."""
        out: list[tuple[str, str]] = []
        for name, value in items:
            key = _key(name)
            if key == "cookie":
                # Cut at every ";", quoted or not, so that no reading finds another cookie in what is left.
                pairs = [pair.strip(" \t") for pair in value.split(";")]
                kept = "; ".join([pair for pair in pairs if _cookie_name(pair) in self.request_cookies])
                if kept:
                    out.append((name, kept))
            elif key != "authorization" or self.authorization:
                out.append((name, value))
        return out

    def _to_client(self, items: list[tuple[str, str]]) -> list[tuple[str, str]]:
        """The upstream's headers without what would change other logins of the client."""
        out: list[tuple[str, str]] = []
        for name, value in items:
            key = _key(name)
            if key == "set-cookie":
                if _cookie_name(value.partition(";")[0]) not in self.response_cookies:
                    continue
            elif key == "clear-site-data" or (key in _CHALLENGES and not self.authorization):
                continue
            out.append((name, value))
        return out


def _cookie_name(pair: str) -> str:
    """The name of a cookie as browsers read it; "" without a "=": then the text is all value."""
    name, equals, _ = pair.partition("=")
    return name.strip(" \t") if equals else ""


class ProxyResponse(StreamResponse):
    """The answer of another server: the request is passed on, and so is what comes back.

    >>> client = AsyncClient()
    >>> @app.route("*", "/addon/{path:.*}")
    ... async def addon(request: AsyncRequest) -> ProxyResponse:
    ...     return ProxyResponse(client, "http://127.0.0.1:8099", path=request.match_info["path"])

    Method, query, headers and body go to ``url`` as they came, without the
    client's own headers, cookies, auth and redirects. Status, headers and
    body come back likewise: compressed bodies stay compressed. The bodies
    are moved natively in both directions, as fast as the slower side takes
    them, and never collected in memory.

    * ``client``: an :class:`~wirehawk.client.AsyncClient` or a
      :class:`~wirehawk.client.SyncClient` (in ``def`` handlers), used for its
      connections, TLS, proxy and address settings. Share one between requests.
    * ``url``: scheme, host and port, and a path that goes before ``path``.
    * ``path``: the path to ask for, decoded, like a value of
      ``request.match_info``; ``None``: that of the request. Text at the end
      of the request's path is sent the way the client encoded it. ``.`` and
      ``..`` segments are refused with a 400, also if they are encoded or
      separated by backslashes. One leading ``/`` is ignored.
    * ``set_headers``: headers to send upstream, in place of the client's.
      Text outside ASCII is sent as UTF-8.
    * ``remove_headers``: names of headers not to send upstream.
    * ``credentials``: a :class:`ProxyCredentials` that says which logins and cookies pass in each
      direction. ``None``: all of them. ``set_headers`` and ``remove_headers`` win over it.
    * ``timeout``: as in the client's methods; by default the client's.
    * ``websocket``: limits, pings and compression of both sides of a
      WebSocket; by default those of the application's and the client's
      configuration. Without ``allowed_origins`` or ``require_origin`` the application's apply.

    ``X-Forwarded-For``, ``X-Forwarded-Host`` and ``X-Forwarded-Proto`` are
    set. What a client claims in them counts only if it is one of
    ``ServerConfig.trusted_proxies``.

    Headers and cookies set on this response are added to the upstream's;
    a header replaces the upstream's of that name. :attr:`status` and the
    upstream's headers are known when the response is sent, so
    ``on_response_prepare`` hooks see them and middlewares don't.

    An upstream that can't be reached or breaks the protocol is a 502, one
    that takes too long a 504. If its body breaks off, so does the response.

    A WebSocket handshake is passed on as well. Once the upstream has accepted
    it, messages and the closing go in both directions until both sides have
    closed. An upstream that refuses it answers with its own status. If the
    client has reached its ``Limits(max_websockets=)``, the answer is a 503.
    """

    __slots__ = (
        "_client",
        "_credentials",
        "_path",
        "_remove",
        "_sent",
        "_set",
        "_timeout",
        "_upstream",
        "_websocket",
    )

    def __init__(
        self,
        client: Client,
        url: str | URL,
        *,
        path: str | None = None,
        set_headers: HeadersInput = None,
        remove_headers: Iterable[str] = (),
        credentials: ProxyCredentials | None = None,
        timeout: Timeout | float | None | EllipsisType = ...,
        websocket: WebSocketConfig | None = None,
    ) -> None:
        super().__init__()
        if not isinstance(client, _client_type()):
            raise TypeError(f"client must be an AsyncClient or a SyncClient, not {type(client).__name__}")
        base = URL.parse(url)
        if base.scheme not in ("http", "https") or not base.host:
            raise ValueError("url must be an absolute http:// or https:// URL")
        if base.username or base.password or base.query or base.fragment:
            raise ValueError("url must not have credentials, a query or a fragment")
        if path is not None and not isinstance(path, str):
            raise TypeError(f"path must be a str or None, not {type(path).__name__}")
        if isinstance(remove_headers, str):
            raise TypeError("remove_headers takes several names, not a str")
        if credentials is not None and not isinstance(credentials, ProxyCredentials):
            raise TypeError(f"credentials must be a ProxyCredentials or None, not {type(credentials).__name__}")
        if websocket is not None and not isinstance(websocket, WebSocketConfig):
            raise TypeError(f"websocket must be a WebSocketConfig or None, not {type(websocket).__name__}")
        self._client = client
        self._upstream = base
        self._path = path
        self._credentials = credentials
        self._websocket = websocket
        self._set: list[tuple[str, str]] = Headers(set_headers).multi_items() if set_headers else []
        for name, value in self._set:
            _header_name(name, "set_headers")
            if _key(name) in _FRAMING:
                raise ValueError(f"set_headers must not have {name}: it belongs to the connection")
            if not valid_field_value(value):
                raise ValueError(f"set_headers has an invalid value for {name}")
        # As UTF-8 always: the native layer sends what fits as Latin-1, so the
        # encoding of a user's name would depend on its letters.
        self._set = [(name, value.encode().decode("latin-1")) for name, value in self._set]
        self._remove = {_key(_header_name(name, "remove_headers")) for name in remove_headers}
        if isinstance(timeout, EllipsisType):
            self._timeout: Timeout | None = None
        else:
            from wirehawk.client import Timeout

            self._timeout = Timeout.of(timeout)
        self._sent = False

    # ------------------------------------------------------------ the request
    def _target(self, request: Request) -> URL:
        """The URL to ask for."""
        raw = request.raw_path
        if raw == "*":
            raise HTTPBadRequest(text="invalid request target")
        path = self._path
        if path is None:
            tail = raw[1:]
        else:
            path = path.removeprefix("/")
            tail = self._raw_tail(request, path)
        tail = _escape_target(tail)  # checked as it is sent
        if _DOT_SEGMENT.search(tail):
            raise HTTPBadRequest(text="invalid path")
        base = self._upstream
        path = f"{base.path.rstrip('/')}/{tail}"
        return URL(base.scheme, base.host, base.port, path, request.query_string)

    @staticmethod
    def _raw_tail(request: Request, path: str) -> str:
        """``path`` as the client wrote it if the request's path ends with it, else encoded."""
        whole = request.path
        if path and whole.endswith("/" + path):
            # The separators of the raw and the decoded path are the same ones, in order.
            nth = whole.count("/", 0, len(whole) - len(path))
            for n, slash in enumerate(_RAW_SLASH.finditer(request.raw_path), 1):
                if n == nth:
                    tail = request.raw_path[slash.end() :]
                    if _decode_path(tail) == path:
                        return tail
                    break
        try:
            return quote(path, safe=_PATH_SAFE)
        except UnicodeEncodeError as exc:  # a lone surrogate
            raise HTTPBadRequest(text="invalid path") from exc

    def _request_headers(self, request: Request) -> list[tuple[str, str]]:
        items = request.headers.raw()
        peer = peer_ip(request.remote_address.host)
        trusted = any(peer in network for network in cast("Iterable[Any]", request._config.trusted_proxies))
        replaced = self._remove | {_key(name) for name, _ in self._set}
        dropped = _REQUEST_DROPPED | _connection_options(items) | replaced
        if self._credentials is not None:
            items = self._credentials._to_upstream(items)
        out: list[tuple[str, str]] = []
        cookies: list[str] = []
        for name, value in items:
            key = _key(name)
            if key in dropped or (not trusted and (key.startswith("x-forwarded-") or key == "x-real-ip")):
                continue
            if key == "cookie":  # HTTP/2 and HTTP/3 may split it, HTTP/1.1 must not (RFC 9113 8.2.3)
                cookies.append(value)
            else:
                out.append((name, value))
        if cookies:
            out.append(("Cookie", "; ".join(cookies)))
        chain = [*(request.headers.get_all("x-forwarded-for") if trusted else ()), str(peer)]
        if "x-forwarded-for" not in replaced:
            out.append(("X-Forwarded-For", ", ".join(chain)))
        for name, fallback in (("X-Forwarded-Host", request.host), ("X-Forwarded-Proto", request.scheme)):
            if _key(name) in replaced:
                continue
            # Preserve every line so the upstream can reject ambiguous values.
            values = request.headers.get_all(name) if trusted else ()
            if values:
                out.extend((name, value) for value in values)
            elif fallback:
                out.append((name, fallback))
        out.extend(self._set)
        return out

    def _body_read(self, request: Request) -> bytes | None:
        """The body if the application has read it; ``None``: it is still with the connection."""
        body = request._body
        if body is None:
            if request._channel.exchange.body_touched:
                raise RuntimeError(
                    "a ProxyResponse cannot pass on a partly read body: read all of it with request.read(), or nothing"
                )
            return None
        if request._reader()._at.taken != len(body):
            raise RuntimeError("a ProxyResponse cannot pass on a partly read body: request.read() got only the rest")
        return body

    def _begin(self, request: Request) -> _ForwardRequest:
        """The request to send upstream, without its body."""
        from wirehawk.client.models import _ForwardRequest

        if self._sent:
            raise RuntimeError("a ProxyResponse answers one request: create one for each")
        if self._client.is_closed:  # an error of the application, not of the upstream
            raise RuntimeError("client is closed")
        self._sent = True
        if request.method == "CONNECT" and not request.is_websocket:
            raise HTTPNotImplemented(text="501: CONNECT is not proxied")
        if request._body_too_large():
            raise HTTPRequestEntityTooLarge()
        return _ForwardRequest(
            method=request.method,
            url=self._target(request),
            headers=Headers._from_list(self._request_headers(request)),
            timeout=self._timeout,
        )

    @staticmethod
    def _put_body(outgoing: _ForwardRequest, request: Request, body: bytes | None, intercepted: bool) -> None:
        if not intercepted:  # also with the body at hand: it notices when the client leaves
            outgoing.forward_body = _core.ForwardBody(request._channel.exchange, body)
        elif body or request.content_length is not None:
            outgoing.content = body

    # ------------------------------------------------------------ the response
    def _failed(self, request: Request, outgoing: _ForwardRequest, exc: WirehawkError) -> None:
        """Raise the HTTP error for a request that got no answer; returns if nobody is left to get one."""
        body = outgoing.forward_body
        failure = body.failure if body is not None else None
        if failure is None:
            self._report(request, exc)
            if isinstance(exc, TimeoutException):
                raise HTTPGatewayTimeout() from exc
            raise HTTPBadGateway() from exc
        if isinstance(failure, ConnectionClosedError):
            request.abort()
            return
        if isinstance(failure, PayloadTooLargeError):
            raise HTTPRequestEntityTooLarge() from failure
        if isinstance(failure, ReadTimeout):
            raise HTTPRequestTimeout() from failure
        raise HTTPBadRequest() from failure

    def _report(self, request: Request, exc: WirehawkError) -> None:
        base = self._upstream
        log.warning(
            "Proxying %s to %s://%s failed: %s: %s", request.method, base.scheme, base.netloc, type(exc).__name__, exc
        )

    def _take_head(self, upstream: ClientResponse) -> None:
        if upstream.status_code < 200:
            raise HTTPBadGateway()
        self._set_head(upstream.status_code, upstream.headers.raw(), upstream.reason_phrase)

    def _set_head(self, status: int, items: list[tuple[str, str]], reason: str = "") -> None:
        """Status and headers of the upstream, below those the application set on this response."""
        own = [(name, value) for name, value in self.headers.multi_items() if _key(name) not in _FRAMING]
        dropped = _RESPONSE_DROPPED | _connection_options(items)
        dropped |= {_key(name) for name, _ in own} - {"set-cookie"}
        if self._credentials is not None:
            items = self._credentials._to_client(items)
        self.headers = Headers._from_list([(name, value) for name, value in items if _key(name) not in dropped] + own)
        self.status = status
        if self._reason is None:
            self._reason = reason if reason and valid_reason(reason) else None

    @staticmethod
    def _native_stream(upstream: ClientResponse) -> _core.ResponseStream | None:
        """The body to relay, taken from ``upstream``; ``None``: it isn't one of the network."""
        stream = upstream._stream
        if not isinstance(stream, _core.ResponseStream):
            return None
        upstream._stream = None
        return stream

    # ------------------------------------------------------------ WebSockets
    def _open_websocket(self, request: Request, outgoing: _ForwardRequest) -> WebSocketOpen:
        """The handshake to send upstream; refuses one that this server would not accept."""
        WebSocketHandshake.negotiate(request, (), self._websocket, None)
        # As it goes to the upstream: remove_headers and set_headers apply.
        offers = [value for name, value in outgoing.headers.raw() if _key(name) == "sec-websocket-protocol"]
        offered = [p.strip() for value in offers for p in value.split(",")]
        outgoing.headers = Headers._from_list(
            [(name, value) for name, value in outgoing.headers.raw() if not _key(name).startswith("sec-websocket-")]
        )
        outgoing.forward_body = _core.ForwardBody(request._channel.exchange, b"")  # notices when the client leaves
        return self._client._websocket_forward(outgoing, [p for p in offered if p], self._websocket)

    def _handshake_failed(self, request: Request, outgoing: _ForwardRequest, exc: WirehawkError) -> bytes | None:
        """Take over the upstream's refusal and return its body; raises if it didn't answer.

        ``None``: the client has left, nobody is there to answer.
        """
        if outgoing.forward_body is not None and outgoing.forward_body.failure is not None:
            request.abort()
            return None
        status = exc.status_code if isinstance(exc, WebSocketHandshakeError) else None
        # Over HTTP/2 and HTTP/3 a 2xx would accept the WebSocket.
        if status is None or status < 300:
            self._report(request, exc)
            if isinstance(exc, WebSocketLimitError):
                raise HTTPServiceUnavailable() from exc
            if isinstance(exc, TimeoutException):
                raise HTTPGatewayTimeout() from exc
            raise HTTPBadGateway() from exc
        refusal = cast(WebSocketHandshakeError, exc)
        headers, body = refusal.headers or Headers(), refusal.body
        declared = headers.get("content-length")
        dropped = {"content-length"}
        if len(body) >= _REFUSAL_CAP if declared is None else declared.strip() != str(len(body)):
            body = b""  # only its beginning is there
            dropped |= {"content-type", "content-encoding"}
        self._set_head(status, [(name, value) for name, value in headers.raw() if _key(name) not in dropped])
        return body

    def _accept(self, request: Request, upstream: WebSocket) -> WebSocketHandshake:
        """The answer to the client, as the upstream answered."""
        protocols = (upstream.subprotocol,) if upstream.subprotocol else ()
        handshake = WebSocketHandshake.negotiate(request, protocols, self._websocket, None)
        self._prepared = self._eof = True
        handshake.response_headers.extend(
            (name, value)
            for name, value in self._wire_headers()
            if name != ":reason" and not _key(name).startswith("sec-websocket-")
        )
        return handshake

    async def _join_async(self, request: AsyncRequest, outgoing: _ForwardRequest) -> None:
        client = self._client
        prep = request._prepare
        upstream: WebSocket
        try:
            opening = self._open_websocket(request, outgoing)
            if client._is_async:
                upstream, head = await cast("AsyncClient", client)._connect_websocket(opening)
            else:
                upstream, head = await self._connect_in_thread(cast("SyncClient", client), opening)
        except WirehawkError as exc:
            body = self._handshake_failed(request, outgoing, exc)
            if body is None:
                return
            if prep is not None:
                await self._arun_hooks(prep, request)
            if not self._abort_started(request):
                self._prepared = self._eof = True
                self._hand_over(request, self.status, self._head(request), body)
            return
        try:
            self._set_head(101, head.headers)
            if prep is not None:
                await self._arun_hooks(prep, request)
            if self._abort_started(request):
                return
            handshake = self._accept(request, upstream)
            ch = request._channel
            self._claiming(ch)
            try:
                native = await ch.accept_websocket(handshake.response_headers, handshake.options)
            except ConnectionClosedError:  # the client is gone
                request.abort()
                return
            except InvalidRequestError:  # another response was faster
                self._lost(request)
                return
            ws = AsyncWebSocket(native, ch._bridge, subprotocol=handshake.subprotocol, extensions=handshake.extensions)
            request._accepted(ws)
            try:
                done: asyncio.Future[None] = asyncio.get_running_loop().create_future()
                _core.relay_websockets(native, upstream._native, ch._native, done)
                await done
            finally:
                ws.abort()  # nothing to do if it has ended
        finally:
            upstream.abort()

    @staticmethod
    async def _connect_in_thread(client: SyncClient, opening: WebSocketOpen) -> tuple[SyncWebSocket, _core.Response]:
        return await _in_thread(lambda: client._connect_websocket(opening), _abort_websocket)

    def _join_sync(self, request: SyncRequest, outgoing: _ForwardRequest) -> None:
        client = self._client
        prep = request._prepare
        try:
            opening = self._open_websocket(request, outgoing)
            upstream, head = cast("SyncClient", client)._connect_websocket(opening)
        except WirehawkError as exc:
            body = self._handshake_failed(request, outgoing, exc)
            if body is None:
                return
            if prep is not None:
                self._run_hooks(prep, request)
            if not self._abort_started(request):
                self._prepared = self._eof = True
                self._hand_over(request, self.status, self._head(request), body)
            return
        try:
            self._set_head(101, head.headers)
            if prep is not None:
                self._run_hooks(prep, request)
            if self._abort_started(request):
                return
            handshake = self._accept(request, upstream)
            self._claiming(request._channel)
            try:
                native = request._channel.accept_websocket(handshake.response_headers, handshake.options)
            except ConnectionClosedError:
                request.abort()
                return
            except InvalidRequestError:
                self._lost(request)
                return
            ws = SyncWebSocket(native, subprotocol=handshake.subprotocol, extensions=handshake.extensions)
            request._accepted(ws)
            try:
                _core.relay_websockets_sync(native, upstream._native)
            finally:
                ws.abort()
        finally:
            upstream.abort()

    # ------------------------------------------------------------ sending
    async def _send_async(self, request: AsyncRequest) -> None:
        if self._abort_started(request):
            return
        outgoing = self._begin(request)
        if request.is_websocket:
            await self._join_async(request, outgoing)
            return
        client = self._client
        body = self._body_read(request)
        intercepted = client._intercepts(outgoing)
        if body is None and intercepted:
            body = await request.read()
        self._put_body(outgoing, request, body, intercepted)
        try:
            if client._is_async:
                upstream: ClientResponse = await cast("AsyncClient", client)._send_single(
                    outgoing, True, client._deadline(outgoing)
                )
            else:
                upstream = await self._fetch_in_thread(cast("SyncClient", client), outgoing)
        except WirehawkError as exc:
            self._failed(request, outgoing, exc)
            return
        try:
            self._take_head(upstream)
            prep = request._prepare
            if prep is not None:
                await self._arun_hooks(prep, request)
            if self._abort_started(request):
                return
            self._prepared = self._eof = True
            stream = self._native_stream(upstream)
            ch = request._channel
            if stream is None:
                data = cast(Any, upstream).read()
                if inspect.isawaitable(data):  # an AsyncResponse; a mock's body is complete
                    data = await data
                self._hand_over(request, self.status, self._head(request), data)
            else:
                head = self._head(request)
                self._claiming(ch)
                if not await ch.relay(self.status, head, stream, self._write_timeout):
                    stream.cancel()
                    self._lost(request)
        except WirehawkError as exc:
            self._broke_off(request, exc)
        finally:
            upstream._close()

    @staticmethod
    async def _fetch_in_thread(client: SyncClient, outgoing: _ForwardRequest) -> SyncResponse:
        """The blocking client's answer; its connection is freed if nobody waits for it any more."""
        deadline = client._deadline(outgoing)
        return await _in_thread(lambda: client._send_single(outgoing, True, deadline), _close_response)

    def _send_sync(self, request: SyncRequest) -> None:
        if self._abort_started(request):
            return
        client = self._client
        if client._is_async:
            raise TypeError("a ProxyResponse from a def handler needs a SyncClient, not an AsyncClient")
        outgoing = self._begin(request)
        if request.is_websocket:
            self._join_sync(request, outgoing)
            return
        body = self._body_read(request)
        intercepted = client._intercepts(outgoing)
        if body is None and intercepted:
            body = request.read()
        self._put_body(outgoing, request, body, intercepted)
        try:
            upstream = cast("SyncClient", client)._send_single(outgoing, True, client._deadline(outgoing))
        except WirehawkError as exc:
            self._failed(request, outgoing, exc)
            return
        try:
            self._take_head(upstream)
            prep = request._prepare
            if prep is not None:
                self._run_hooks(prep, request)
            if self._abort_started(request):
                return
            self._prepared = self._eof = True
            stream = self._native_stream(upstream)
            ch = request._channel
            if stream is None:
                self._hand_over(request, self.status, self._head(request), upstream.read())
            else:
                head = self._head(request)
                self._claiming(ch)
                if not ch.relay(self.status, head, stream, self._write_timeout):
                    stream.cancel()
                    self._lost(request)
        except WirehawkError as exc:
            self._broke_off(request, exc)
        finally:
            upstream._close()

    def _broke_off(self, request: Request, exc: WirehawkError) -> None:
        """The body ended early. After the head there is no other answer: the exchange was aborted."""
        channel = request._channel
        if not channel.started:
            raise exc
        self._report(request, exc)
        if channel.responding is self and not channel.claiming:
            self._lost(request)  # it was another response that started


async def _in_thread[R](call: Callable[[], R], discard: Callable[[asyncio.Future[R]], None]) -> R:
    """Run ``call`` of a blocking client in the default executor; ``discard`` its result if nobody waits any more.

    The client's callbacks (``resolver``, ``address_filter``) see the context variables of this task, and what
    they set is set in the task as well, as with an AsyncClient. Not if the task is cancelled: they may still run.
    """
    ctx = contextvars.copy_context()
    running = asyncio.get_running_loop().run_in_executor(None, ctx.run, call)
    try:
        result = await asyncio.shield(running)
    except asyncio.CancelledError:
        running.add_done_callback(discard)
        raise
    except Exception:
        take_over(ctx)
        raise
    else:
        take_over(ctx)
        return result
    finally:
        del running  # it holds the error, whose traceback holds this frame


def _abort_websocket(connecting: asyncio.Future[tuple[SyncWebSocket, _core.Response]]) -> None:
    if not connecting.cancelled() and connecting.exception() is None:
        connecting.result()[0].abort()


def _close_response(fetching: asyncio.Future[SyncResponse]) -> None:
    if not fetching.cancelled() and fetching.exception() is None:
        fetching.result()._close()
