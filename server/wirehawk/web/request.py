"""Incoming requests: :class:`AsyncRequest` (async handlers) and :class:`SyncRequest` (blocking handlers)."""

from __future__ import annotations

import re
import threading
import weakref
from collections.abc import AsyncIterator, Hashable, Iterator, Mapping, Sequence
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from typing import TYPE_CHECKING, Any, TypeVar, cast, overload
from urllib.parse import unquote

from wirehawk import _core
from wirehawk.exceptions import ConnectionClosedError, InvalidRequestError
from wirehawk.http import URL, Address, Headers, HeadersInput, http_version_label
from wirehawk.http.charset import text_codec
from wirehawk.http.cookies import parse_cookie_headers
from wirehawk.http.url import _escape_target
from wirehawk.tls import TLSInfo
from wirehawk.websocket import AsyncWebSocket, SyncWebSocket, WebSocketConfig

from ._channel import AsyncChannel, SyncChannel, take_response
from ._fields import check_timeout
from ._forwarded import (
    RawAddress,
    client_address,
    client_network,
    forwarded_host,
    forwarded_scheme,
    origin_of,
    peer_ip,
    to_ip,
)
from ._save import Digest, StrPath, save_async, save_sync
from .exceptions import HTTPBadRequest, HTTPUnsupportedMediaType
from .forms import FormData, _parse_pairs
from .keys import RequestKey, RequestState
from .listener import IP_LISTENER, Listener
from .multipart import (
    DEFAULT_MAX_PART_HEADER_SIZE,
    DEFAULT_MAX_PART_HEADERS,
    DEFAULT_MAX_PARTS,
    AsyncMultipartReader,
    MultipartError,
    SyncMultipartReader,
    _parse_content_type,
)
from .response import StreamResponse
from .routing import _ENCODED_SLASH, MatchInfo, _check_body_size
from .streams import AsyncBodyReader, BodyReader, SyncBodyReader
from .websocket import WebSocketHandshake

if TYPE_CHECKING:
    from .app import Application
    from .login import LoginAttempt
    from .server import Server

__all__ = ["AsyncRequest", "Request", "SyncRequest"]

#: Held to keep the headers that a request made first: a ``def`` handler's thread and the event loop
#: (a middleware that gave up on the handler) may look at them at the same time.
_first_headers = threading.Lock()

_PERCENT_2F = re.compile("%2[Ff]")

T = TypeVar("T")
D = TypeVar("D")


def _decode_path(raw: str) -> str:
    if not raw.isascii():
        # The engine passes the target's bytes as Latin-1: decode them as
        # UTF-8, like percent-encoded bytes (request.url.path holds them
        # percent-encoded, so unquote(request.url.path) == request.path).
        return unquote(raw.encode("latin-1"))
    return unquote(raw) if "%" in raw else raw


def _target_parts(raw_path: str, qs: str) -> tuple[str, str, str]:
    """``raw_path``, ``query_string`` and ``path`` of a request whose target has these before and after the ``?``."""
    if not qs.isascii() or "#" in qs:
        # "#" (any protocol) or raw non-ASCII bytes (HTTP/2, HTTP/3; the
        # engine passes bytes as Latin-1): percent-encoded as in
        # request.url.query, so query values decode as UTF-8 like the path.
        qs = _escape_target(qs)
    path = raw_path if "%" not in raw_path and raw_path.isascii() else _decode_path(raw_path)
    return raw_path, qs, path


def _routing_path(raw_path: str, path: str) -> str:
    """``path``, the decoded ``raw_path``, for the router, which tells an encoded slash from a separator."""
    if "%2F" not in raw_path and "%2f" not in raw_path:
        return path
    return _ENCODED_SLASH.join(map(_decode_path, _PERCENT_2F.split(raw_path)))


class Request:
    """The common base of :class:`AsyncRequest` and :class:`SyncRequest`.

    It holds everything that doesn't depend on the form: the request line,
    headers, cookies, query, :attr:`state`, :attr:`match_info`, body limits
    and :meth:`abort`. Reading the body and accepting a WebSocket are awaited
    on ``AsyncRequest`` and block on ``SyncRequest``, so they live only
    there. Use ``Request`` in annotations that accept either form
    (middlewares and helpers shared by both kinds of handlers, access log
    formatters, ``on_response_prepare`` hooks); the server creates the
    requests, and ``Request`` itself cannot be instantiated.
    """

    __slots__ = (
        "_body",
        "_channel",
        "_config",
        "_content",
        "_cookie_fields",
        "_cookies",
        "_headers",
        "_path",
        "_prepare",
        "_query",
        "_query_string",
        "_raw_path",
        "_server",
        "_state",
        "_url",
        "_websocket",
        "app",
        "match_info",
    )

    def __init__(
        self,
        channel: AsyncChannel | SyncChannel,
        app: Application,
        match_info: MatchInfo,
        parts: tuple[str, str, str] | None = None,
    ) -> None:
        """``parts``: what :func:`_target_parts` made of the target, if the caller has it."""
        if type(self) is Request:
            raise TypeError(
                "Request is the common base of the two request forms; the server passes an AsyncRequest "
                "to async def handlers and a SyncRequest to def handlers"
            )
        self._channel = channel
        self.app = app
        #: The config of the server that the request came in on, which sets this and the next one. The
        #: application may have another: that of the last server made for it.
        self._config = app.config
        #: What the server does to a response before its head is sent; None: nothing.
        self._prepare = app._response_prepare
        #: The server, set by it like the config; None: there is none, or it is gone.
        self._server: weakref.ref[Server] | None = None
        self.match_info = match_info
        #: Per-request storage (:attr:`state`), created on first write.
        self._state: dict[Any, Any] | None = None
        self._url: URL | None = None
        self._headers: Headers | None = None
        self._cookies: dict[str, str] | None = None
        self._cookie_fields: list[str] | None = None  # the headers that they were parsed from
        self._query: dict[str, str] | None = None
        self._body: bytes | None = None  # request.read()'s result
        self._content: AsyncBodyReader | SyncBodyReader | None = None
        #: The accepted WebSocket; the dispatcher closes it when the handler exits.
        self._websocket: AsyncWebSocket | SyncWebSocket | None = None
        if parts is None:
            raw_path, _, qs = channel.exchange.target.partition("?")
            parts = _target_parts(raw_path, qs)
        self._raw_path, self._query_string, self._path = parts

    def _accepted(self, ws: AsyncWebSocket | SyncWebSocket) -> None:
        self._websocket = ws
        self._channel.websocket = ws._native
        if (active := self._channel.active) is not None:  # after the line above: see ActiveRequests.add()
            active.accepted(ws._native)

    def _routing_path(self) -> str:
        """:attr:`path` for the router, which tells an encoded slash from a separator."""
        return self._path if "%" not in self._raw_path else _routing_path(self._raw_path, self._path)

    # ------------------------------------------------------------ per-request state
    @property
    def state(self) -> RequestState:
        """Per-request storage for middlewares and handlers, keyed by :class:`RequestKey` or ``str``.

        A ``dict``, created on first use; ``request[key]`` and
        ``request.get(key)`` access the same storage without creating it.
        """
        if self._state is None:
            self._state = RequestState()
        return cast(RequestState, self._state)

    @state.setter
    def state(self, value: dict[Any, Any]) -> None:
        self._state = value

    @overload
    def __getitem__(self, key: RequestKey[T]) -> T: ...
    @overload
    def __getitem__(self, key: str) -> Any: ...
    def __getitem__(self, key: str | RequestKey[Any]) -> Any:
        if self._state is None:
            raise KeyError(key)
        return self._state[key]

    @overload
    def __setitem__(self, key: RequestKey[T], value: T) -> None: ...
    @overload
    def __setitem__(self, key: str, value: Any) -> None: ...
    def __setitem__(self, key: str | RequestKey[Any], value: Any) -> None:
        self.state[key] = value

    def __delitem__(self, key: str | RequestKey[Any]) -> None:
        if self._state is None:
            raise KeyError(key)
        del self._state[key]

    def __contains__(self, key: object) -> bool:
        return self._state is not None and key in self._state

    @overload
    def get(self, key: RequestKey[T], default: None = None) -> T | None: ...
    @overload
    def get(self, key: RequestKey[T], default: T) -> T: ...
    @overload
    def get(self, key: RequestKey[T], default: D) -> T | D: ...
    @overload
    def get(self, key: str, default: Any = None) -> Any: ...
    def get(self, key: str | RequestKey[Any], default: Any = None) -> Any:
        """``request.state.get(key, default)``, without creating the state."""
        if self._state is None:
            return default
        return self._state.get(key, default)

    # Not a container to iterate: without this, __getitem__ would make
    # iter(request) silently try request[0], request[1], ...
    __iter__ = None

    # ------------------------------------------------------------ request line
    @property
    def method(self) -> str:
        return self._channel.exchange.method

    @property
    def path(self) -> str:
        """Percent-decoded path.

        An encoded slash (``%2F``) can't be told from a separator here. Routes
        can: ``/a%2Fb`` is one segment to them.
        """
        return self._path

    @property
    def raw_path(self) -> str:
        """The path as sent (not decoded), without the query: see :attr:`path_qs`."""
        return self._raw_path

    @property
    def path_qs(self) -> str:
        """The request target: path and query as sent (``*`` for ``OPTIONS *``).

        For links back to this request, e.g. a login redirect's ``?next=``
        (quote it there). Raw non-ASCII bytes and ``#`` are percent-encoded as
        in :attr:`url`. The peer chooses it: a target such as ``//evil.example/``
        is another host's URL when used as a ``Location``.
        """
        return _escape_target(self._channel.exchange.target)

    @property
    def query_string(self) -> str:
        """The query as sent, raw non-ASCII bytes percent-encoded (as in ``request.url.query``)."""
        return self._query_string

    @property
    def query(self) -> dict[str, str]:
        """Query parameters (first value wins; use :meth:`query_all` for repeats)."""
        if self._query is None:
            self._query = dict(reversed(_parse_pairs(self._query_string)))
        return self._query

    def query_all(self, name: str) -> list[str]:
        return [v for k, v in _parse_pairs(self._query_string) if k == name]

    @property
    def scheme(self) -> str:
        return self._channel.exchange.scheme

    @property
    def host(self) -> str:
        return self._channel.exchange.authority

    @property
    def url(self) -> URL:
        """The request's URL: host and port from ``Host`` / ``:authority`` only, path and query as sent.

        ``unquote(request.url.path) == request.path``. A ``Host`` that is not a
        canonical host name or address (``%65vil``, ``0x7f.1``, ``a:b``) raises
        :class:`HTTPBadRequest` (the peer gets a 400).
        """
        if self._url is None:
            # Peer-controlled: parsed without the process-wide client URL cache.
            try:
                self._url = URL._for_request(self.scheme, self.host, self._channel.exchange.target)
            except InvalidRequestError as exc:
                raise HTTPBadRequest(text="invalid Host or request target") from exc
        return self._url

    @property
    def public_url(self) -> URL:
        """The request's URL as the client sees it: :attr:`public_origin` with the path and query as received.

        The client chooses the path, as in :attr:`url`. Raises as
        :attr:`public_origin` does.
        """
        scheme, authority = self._public_authority()
        try:
            url = URL._for_request(scheme, authority, self._channel.exchange.target)
        except InvalidRequestError as exc:
            raise HTTPBadRequest(text="invalid Host or request target") from exc
        if not url.host:  # HTTP/1.0, or an empty Host
            raise HTTPBadRequest(text="no Host")
        return url

    @property
    def public_scheme(self) -> str:
        """``"http"`` or ``"https"``, as the client sees it: that of :attr:`public_origin`, also without a valid host.

        Raises as :attr:`public_origin` does for the headers of a proxy.
        """
        return self._public_authority()[0]

    @property
    def public_origin(self) -> str:
        """The origin the client uses, for absolute links: ``"https://app.example"``, without a trailing slash.

        ``ServerConfig.public_origin`` if it is set. Otherwise that of
        :attr:`scheme` and :attr:`host`, which with
        ``ServerConfig.forwarded_origin`` a trusted proxy's
        ``X-Forwarded-Proto`` and ``X-Forwarded-Host`` replace.

        Raises :class:`HTTPBadRequest` (the peer gets a 400) if one of these
        headers is a list, repeated or invalid, if the request passed fewer
        proxies than ``ServerConfig.proxy_hops``, or if there is no valid
        host. Unless ``ServerConfig.public_origin`` is set, a client that
        reaches the server directly chooses the host.
        """
        return self._config.public_origin or origin_of(self.public_url)

    def _public_authority(self) -> tuple[str, str]:
        """The scheme and host of :attr:`public_origin`; the host may still be an invalid ``Host``."""
        config = self._config
        if config.public_origin is not None:
            scheme, _, authority = config.public_origin.partition("://")
            return scheme, authority
        scheme, authority = self.scheme, self.host
        if not config.forwarded_origin:
            return scheme, authority
        hops = config.proxy_hops
        _, passed, believed, _, protos, hosts = _core.scan_forwarded(
            self.headers.raw(), self._channel.exchange.remote[0], config._trusted, hops, False
        )
        if not believed or not (protos or hosts):
            return scheme, authority
        if hops is not None and passed < hops:
            # It did not come through the outermost proxy, which replaces what clients send.
            raise HTTPBadRequest(text="the request passed fewer proxies than expected")
        if protos:
            proto = forwarded_scheme(protos)
            if proto is None:
                raise HTTPBadRequest(text="invalid X-Forwarded-Proto")
            scheme = proto
        if hosts:
            host = forwarded_host(hosts)
            if host is None:
                raise HTTPBadRequest(text="invalid X-Forwarded-Host")
            authority = host
        return scheme, authority

    @property
    def http_version(self) -> str:
        """``"HTTP/1.0"``, ``"HTTP/1.1"``, ``"HTTP/2"`` or ``"HTTP/3"``."""
        return http_version_label(self._channel.exchange.version)

    @property
    def secure(self) -> bool:
        return self.scheme == "https"

    # ------------------------------------------------------------ headers
    @property
    def headers(self) -> Headers:
        if self._headers is None:
            made = Headers._from_list(self._channel.exchange.headers)
            with _first_headers:
                if self._headers is None:
                    self._headers = made
        return self._headers

    @property
    def raw_headers(self) -> list[tuple[bytes, bytes]]:
        """:attr:`headers` as bytes: names in lower case, values as sent, in the order of arrival.

        What a middleware changed in :attr:`headers` is changed here as well.
        For code that hands them on in this shape, such as a signature check
        or an adapter to another interface: it costs less than encoding
        :attr:`headers`. A new list each time.
        """
        if self._headers is None:
            return self._channel.exchange.raw_headers
        # Somebody has them, and may have changed them.
        return [(name.lower().encode("latin-1"), value.encode("latin-1")) for name, value in self._headers.raw()]

    def cgi_variables(self, script_name: str = "") -> dict[str, Any]:
        """The request as the variables of CGI/1.1 (RFC 3875), for gateways to CGI, FastCGI, WSGI and the like.

        ``script_name``: the beginning of the path that belongs to the
        application behind the gateway. ``PATH_INFO`` is the rest, decoded:
        an encoded slash, which is no separator for the router, is a ``/``
        there (``ServerConfig.strict_paths`` refuses such paths).
        Every value is a ``str`` whose characters stand for bytes (Latin-1).
        A new dict each time.

        ``REMOTE_ADDR`` is :attr:`client_ip` behind a trusted proxy, and there
        is no ``REMOTE_PORT`` then. Neither exists if the address is unknown,
        as on a Unix domain socket. What a middleware changed in
        :attr:`headers` is changed here as well.

        Some headers have no variable, as it could be taken for another's:
        those with ``_`` in their names (``X_User`` for ``X-User``) and
        ``Proxy`` (``HTTP_PROXY`` configures HTTP clients). Nor has
        ``Transfer-Encoding``, which the body arrives without.
        """
        if script_name and (
            not script_name.startswith("/")
            or not (self._path + "/").startswith(script_name + "/")
            or not script_name.isascii()
        ):
            raise ValueError(
                f"script_name must be '' or the ASCII path of a mount that has the request, got {script_name!r}"
            )
        config = self._config
        scheme = self.public_scheme if config.forwarded_origin or config.public_origin else self.scheme
        variables: dict[str, Any] = {
            "GATEWAY_INTERFACE": "CGI/1.1",
            "SERVER_SOFTWARE": "wirehawk",
            "SCRIPT_NAME": script_name,
        }
        headers = None if self._headers is None else self._headers.raw()
        self._channel.exchange.cgi_variables(variables, len(script_name), scheme, headers)
        if config._trusted and (client := str(self.client_ip)) != variables.get("REMOTE_ADDR"):
            variables["REMOTE_ADDR"] = client
            variables.pop("REMOTE_PORT", None)
        return variables

    @property
    def content_type(self) -> str:
        ct = self.headers.get("content-type")
        return _parse_content_type(ct)[0] if ct else ""

    @property
    def charset(self) -> str | None:
        """The ``charset`` parameter of ``Content-Type`` as sent (not validated)."""
        ct = self.headers.get("content-type")
        return _parse_content_type(ct)[1].get("charset") if ct else None

    def _text_codec(self) -> str:
        """The codec for decoding the body: the declared charset (415 if unusable) or UTF-8."""
        label = self.charset
        if label is None:
            return "utf-8"
        codec = text_codec(label)
        if codec is None:
            raise HTTPUnsupportedMediaType(text=f"unsupported charset: {label[:40]!r}")
        return codec

    @property
    def content_length(self) -> int | None:
        n = self._channel.exchange.content_length
        return n if n >= 0 else None

    @property
    def keep_alive(self) -> bool:
        return self._channel.exchange.keep_alive

    # ------------------------------------------------------------ body cap
    @property
    def max_body_size(self) -> int:
        """The request body cap in bytes (0 = unlimited).

        The route's ``max_body_size`` if it has one, else the server's
        ``ServerLimits.max_body_size``, unless changed by :meth:`set_max_body_size`.
        """
        return self._channel.exchange.max_body_size

    def set_max_body_size(self, size: int) -> None:
        """Change the body cap of this request (0 = unlimited), e.g. from a middleware.

        It may be lower or higher than the route's or the server's. It can
        only change before the body is first read (:class:`RuntimeError`
        afterwards). The cap is enforced natively when the body is read: the
        read fails with :class:`HTTPRequestEntityTooLarge` (so does every
        later one) if the declared ``Content-Length`` is above it, before a
        byte is handed to the handler, or once the body grows past it. The
        handler may answer that itself; otherwise the exception is the 413.
        """
        if not self._channel.exchange.set_max_body_size(_check_body_size(size)):
            raise RuntimeError("the body cap cannot change once the request body was read")

    # ------------------------------------------------------------ body read timeout
    @property
    def body_read_timeout(self) -> float:
        """Seconds a body read waits for the client before it fails.

        The route's ``body_read_timeout`` if it has one, else the server's
        ``ServerTimeouts.body_read``, unless changed by :meth:`set_body_read_timeout`.
        """
        return self._channel.exchange.body_read_timeout

    def set_body_read_timeout(self, seconds: float) -> None:
        """Change how long a body read of this request waits for the client.

        It bounds a stall, not the whole upload: every received piece starts
        it again. It applies from the next read on that has to wait. A read
        that times out raises :class:`wirehawk.exceptions.ReadTimeout`; the
        handler can still answer, and gets a 408 sent if it lets the error pass.
        """
        self._channel.exchange.set_body_read_timeout(check_timeout("body_read_timeout", seconds))

    @property
    def body_total_timeout(self) -> float | None:
        """Seconds that this body may take to arrive; ``None``: no limit.

        The route's ``body_total_timeout`` if it has one, else the server's
        ``ServerTimeouts.body_total``, unless changed by :meth:`set_body_total_timeout`.
        """
        return self._channel.exchange.body_total_timeout or None

    def set_body_total_timeout(self, seconds: float | None) -> None:
        """Change how long this body may take to arrive (``None``: no limit).

        It applies from the next read on. The time counts from the first read
        until the body is complete, but not between reads without a limit, or while the server's
        buffer is full because the handler is the slow one. Beyond it the next
        read raises :class:`wirehawk.exceptions.ReadTimeout`, as for
        :meth:`set_body_read_timeout`.
        """
        value = 0.0 if seconds is None else check_timeout("body_total_timeout", seconds)
        self._channel.exchange.set_body_total_timeout(value)

    def _body_too_large(self) -> bool:
        """The declared ``Content-Length`` exceeds the body cap."""
        ex = self._channel.exchange
        limit = ex.max_body_size
        return 0 < limit < ex.content_length

    @property
    def cookies(self) -> Mapping[str, str]:
        fields = self.headers.get_all("cookie")
        if self._cookies is None or fields != self._cookie_fields:  # a middleware may have changed the headers
            self._cookies = parse_cookie_headers(fields)
            self._cookie_fields = fields
        return self._cookies

    # ------------------------------------------------------------ connection
    @property
    def remote_address(self) -> Address:
        """The peer's address: the client's or a proxy's, see :attr:`client_ip`."""
        return Address.from_native(self._channel.exchange.remote)

    @property
    def local_address(self) -> Address | None:
        """The address and port of this machine at which the connection arrived.

        ``None`` on a Unix domain socket and on an adopted connection, which
        have none, and where the system doesn't tell: over HTTP/3 on a
        listener for all interfaces, except on Linux. Behind a proxy it is where the proxy connected to.
        """
        local = self._channel.exchange.local
        return Address.from_native(local) if local[0] else None

    @property
    def client_ip(self) -> IPv4Address | IPv6Address:
        """The client's address, also behind the reverse proxies in ``ServerConfig.trusted_proxies``.

        The peer, unless that is a trusted proxy: then the last address in
        ``X-Forwarded-For`` that is no trusted proxy, at most
        ``ServerConfig.proxy_hops`` entries from its end. IPv4-mapped IPv6
        addresses are IPv4 here, and a zone (``%eth0``) is left out.
        """
        config = self._config
        peer = self._channel.exchange.remote[0]
        if not config._trusted:
            return peer_ip(peer)
        return to_ip(client_address(peer, self.headers, config._trusted, config.proxy_hops))

    def _client_address(self) -> RawAddress:
        """:attr:`client_ip` as the core has it: a key that is quicker to look up."""
        config = self._config
        peer = self._channel.exchange.remote[0]
        if not config._trusted:
            return peer
        return client_address(peer, self.headers, config._trusted, config.proxy_hops)

    @property
    def client_network(self) -> IPv4Network | IPv6Network:
        """The client to count or refuse by: its IPv4 address, or its IPv6 network.

        One IPv6 client usually has a whole ``/64`` and can use any address in
        it. ``ServerLimits.client_ipv6_prefix`` sets the size, as for
        ``max_connections_per_client``.
        """
        return client_network(self._client_address(), self._config.limits.client_ipv6_prefix)

    @property
    def server(self) -> Server:
        """The server that the request came in on, such as for :meth:`Server.status` in a handler.

        An application can have several servers at a time. ``RuntimeError`` for
        a request that no server made, such as a mocked one, and once the
        server is gone: the request doesn't keep it alive.
        """
        server = None if self._server is None else self._server()
        if server is None:
            raise RuntimeError("the request has no server: none made it (a mocked request), or it is gone")
        return server

    @property
    def listener(self) -> Listener:
        """The listener of the connection: a Unix domain socket or adopted one, or the one for TCP and QUIC.

        The server sets it when it accepts the connection, or is handed it;
        no header and no proxy setting changes it. ``request.listener is
        listener`` is true for the requests of the ``listener`` that
        ``start_unix_listener()`` or ``start_adopted_listener()`` returned,
        and ``request.listener.kind`` tells a Unix domain socket
        (:attr:`ListenerKind.UNIX`) and an adopted connection
        (:attr:`ListenerKind.ADOPTED`) from TCP and QUIC
        (:attr:`ListenerKind.IP`). The peer of a Unix domain socket has no IP
        address: :attr:`remote_address` and :attr:`client_ip` are ``::``
        there. On an adopted connection they are what ``adopt_connection()``
        was told.
        """
        # The native connection carries the Listener object itself, from before its first request, and the
        # exchange keeps it: there is no table to look it up in, to grow, or to be behind a new connection.
        listener = self._channel.exchange.listener
        return IP_LISTENER if listener is None else cast("Listener", listener)

    def login_attempt(self, account: Hashable | None) -> LoginAttempt:
        """One verification of credentials under the application's ``login_protection``, as a context manager.

        ``with request.login_attempt(user) as attempt:`` around the check,
        then ``attempt.failed()`` or ``attempt.succeeded()``, in a handler or
        in ``AuthConfig.verify``. ``account`` is the key to count by, ``None``
        for credentials that name none, such as an API key. It is
        :meth:`LoginProtection.attempt` and is not awaited.
        """
        protection = self.app._login_protection
        if protection is None:
            raise RuntimeError(
                "request.login_attempt() needs Application(login_protection=LoginProtection(...)); "
                "for a LoginProtection of your own, call its attempt(request, account)"
            )
        return protection.attempt(self, account)

    @property
    def tls(self) -> TLSInfo | None:
        """TLS session details, including the verified client certificate for mTLS."""
        return TLSInfo.from_native(self._channel.exchange.tls)

    def abort(self, *, connection: bool = False) -> None:
        """Drop the exchange without sending (or finishing) a response.

        For a client that must not get a response at all, or not the rest of
        one already started (a stalled reader, a body that turned out to be
        wrong mid-stream). Callable from handlers and middlewares, before or
        after the response was prepared; it does not block. The handler's
        return value (or the error it raises) is then ignored, and the access
        log shows ``aborted`` in place of a status.

        * HTTP/1.x: the connection is closed at once; response bytes not yet
          written are discarded and the client sees the connection end (TCP
          FIN, or RST if request bytes were still unread), like aiohttp's
          ``request.transport.close()``.
        * HTTP/2: the stream is reset (``RST_STREAM`` ``INTERNAL_ERROR``);
          other requests on the connection go on.
        * HTTP/3: the request stream is reset and reading from it stopped
          (``H3_INTERNAL_ERROR``); other requests go on.

        ``connection=True`` drops the whole connection on HTTP/2 (``GOAWAY``)
        and HTTP/3 (``CONNECTION_CLOSE``) as well, failing the other requests
        on it (e.g. for an abusive client). An accepted WebSocket is aborted
        too.

        Chunks of ``StreamResponse(content=...)`` that the server took ahead of
        time are sent first, for at most 5 seconds if the client doesn't take
        them.

        Only the first call counts: a later ``abort(connection=True)`` does
        not escalate a stream reset. Once the complete response was handed
        over (``Response`` sent, ``write_eof()`` returned) there is nothing left
        to drop: ``abort()`` does nothing and :attr:`aborted` stays ``False``.
        An abort racing the completion (from another thread while
        ``write_eof()`` runs) is best effort: it may be reported as aborted
        although the client got the whole response. On HTTP/1.x with
        pipelining, an earlier response still queued for writing (or, when
        the connection is reset, still in the socket's send buffer) is lost
        with the connection.
        """
        channel = self._channel
        if channel.aborted or channel.finished:
            return
        if self._websocket is not None:
            self._websocket.abort()
        channel.abort(connection)

    @property
    def aborted(self) -> bool:
        """Whether :meth:`abort` dropped this exchange (also when the server did, mid-response)."""
        return self._channel.aborted

    @property
    def disconnected(self) -> bool:
        """Whether the client went away before the response was handed over. Never blocks; for both forms.

        ``True`` once the request's connection or stream ended (closed or
        reset by the client, lost, or closed by the server) while the handler
        still owed the response. It stays ``False`` once the complete response
        was handed over (a ``Response`` returned, ``write_eof()`` called, a
        file response started, a proxied one complete or ended by its client
        before anybody asked), a WebSocket was accepted (which reports its own
        end) or the request was aborted: what happens to the connection after
        that is no news.

        A request is watched from the first time this is read, so that read
        answers ``False`` even if the client is gone already: ask again, as a
        loop does. With ``ServerConfig(client_disconnect=ClientDisconnect.CANCEL)``
        every request is watched from the start. A ``def`` handler that runs
        can't be cancelled, so it polls this:

        >>> updates: queue.Queue[dict[str, object]] = queue.Queue()
        >>> def events(request: SyncRequest) -> Response:
        ...     while not request.disconnected:
        ...         try:
        ...             return json_response(updates.get(timeout=1))
        ...         except queue.Empty:
        ...             continue  # nothing yet: look again whether the client still waits
        ...     return Response(status=204)  # discarded: nobody is left to read it

        What HTTP/1.1 can't tell is described in the server guide ("Client disconnects").
        """
        return self._channel.exchange.disconnected

    @property
    def is_websocket(self) -> bool:
        return WebSocketHandshake.is_request(self)

    # ------------------------------------------------------------ respond()
    def _begin_respond(self, response: object) -> None:
        if not isinstance(response, StreamResponse):
            raise TypeError(f"respond() got {type(response).__name__}, expected a Response")
        channel = self._channel
        if channel.aborted or channel.released:
            raise ConnectionClosedError("connection closed")
        if not take_response(channel, response):
            raise InvalidRequestError("response already started")

    def _respond_failed(self, response: StreamResponse) -> None:
        """Drop a response that began and can't go on: returned by the handler, it would be completed as it is.

        If nothing of it was sent yet, another response can be, or is already.
        """
        channel = self._channel
        if channel.responding is response:
            if channel.claiming and channel.started:
                self.abort()
            channel.responding = None

    def _responded(self, response: StreamResponse) -> None:
        """``response`` was sent, unless the exchange was dropped or another one was faster."""
        channel = self._channel
        won = channel.responding is response
        channel.responding = None  # it refers to the channel; from here on, that it started keeps others away
        if channel.aborted or channel.released:
            raise ConnectionClosedError("connection closed")
        if not won:
            raise InvalidRequestError("response already started")
        channel.response = response  # the access log reports it, whatever the handler does from here on

    # ------------------------------------------------------------ body
    def _reader(self) -> BodyReader:
        raise NotImplementedError

    @property
    def body_exists(self) -> bool:
        """The request has a body (``Content-Length`` > 0, or a chunked / HTTP/2 / HTTP/3 body).

        As in aiohttp, also ``True`` for a streamed body that turns out
        empty; still ``True`` once the body was read.
        """
        return self._reader().body_exists

    @property
    def can_read_body(self) -> bool:
        """Body bytes remain to be read (``False`` without a body or once it was read)."""
        return not self._reader().at_eof()

    def _to_save(self) -> int:
        """The bytes of the body still to come, as far as they are known (0 otherwise)."""
        at = self._reader()._at
        if at.taken and self._reader().at_eof():  # an empty file would look like an empty upload
            raise RuntimeError("the body was read already: there is nothing left to save")
        return max((self.content_length or 0) - at.taken, 0)

    def _multipart_boundary(self) -> str:
        ct = self.headers.get("content-type", "")
        media, params = _parse_content_type(ct)
        if not media.startswith("multipart/"):
            raise MultipartError(f"not a multipart content type: {media[:60] if ct else '(none)'}")
        boundary = params.get("boundary")
        if not boundary:
            raise MultipartError(f"{media[:60]} without boundary")
        return boundary

    def _form(self, body: bytes) -> FormData:
        ct = self.headers.get("content-type", "")
        try:
            return FormData.parse(body, ct, charset=self._text_codec())
        except ValueError as exc:
            if not ct:
                raise HTTPUnsupportedMediaType(text="expected a form body") from exc
            raise HTTPBadRequest(text=str(exc)) from exc

    def _json(self, body: bytes) -> Any:
        try:
            return self._config.json.loads(body)
        except ValueError as exc:
            raise HTTPBadRequest(text="invalid JSON body") from exc

    def __repr__(self) -> str:
        # Without the query, like the access log: it often holds secrets.
        return f"<{type(self).__name__} {self.method} {_escape_target(self._raw_path)}>"


class AsyncRequest(Request):
    """The request passed to ``async def`` handlers."""

    __slots__ = ()
    _channel: AsyncChannel
    _content: AsyncBodyReader | None

    @property
    def content(self) -> AsyncBodyReader:
        """The body as a cancel-safe stream: ``read(n)``, ``readexactly(n)``, ``readany()``, ``iter_chunked(n)``.

        Shared with :meth:`read`, :meth:`iter_chunks` and :meth:`multipart`:
        each continues where the others stopped (``read()`` returns the rest
        of the body and keeps it; the stream is then at its end).
        """
        if self._content is None:
            self._content = AsyncBodyReader(self._channel)
        return self._content

    def _reader(self) -> BodyReader:
        return self.content

    async def read(self) -> bytes:
        """The complete body (bounded by :attr:`max_body_size`, raising :class:`HTTPRequestEntityTooLarge` beyond it).

        Kept: later calls, :meth:`text`, :meth:`json`, :meth:`post`,
        :meth:`iter_chunks` and :meth:`multipart` reuse it. After reads from
        :attr:`content`, the bytes not read yet.
        """
        if self._body is None:
            self._body = await self.content.read()
        return self._body

    async def text(self) -> str:
        return (await self.read()).decode(self._text_codec(), errors="replace")

    async def json(self) -> Any:
        return self._json(await self.read())

    async def post(self) -> FormData:
        return self._form(await self.read())

    async def wait_disconnected(self, timeout: float | None = None) -> bool:
        """Wait until the client goes away; ``True`` then, as :attr:`disconnected`.

        ``False``: ``timeout`` seconds passed, or the client can't go away any
        more, because the complete response was handed over, a WebSocket was
        accepted or the request was aborted. ``timeout=None`` waits as long as
        it takes.

        For a handler that waits for something else meanwhile, next to it in a
        task of its own. Any number of tasks can wait, and a cancelled one
        disturbs no other. A request is watched from the first call.

        >>> work = asyncio.create_task(build_report())
        >>> left = asyncio.create_task(request.wait_disconnected())
        >>> await asyncio.wait([work, left], return_when=asyncio.FIRST_COMPLETED)

        Once it can't happen any more, every call returns ``False`` at once:
        a loop that goes on after the response needs an end of its own.
        """
        return await self._channel.wait_disconnected(None if timeout is None else check_timeout("timeout", timeout))

    async def respond(self, response: StreamResponse) -> None:
        """Send the complete ``response`` now, while the handler goes on: for work that the client need not wait for.

        Takes every response a handler can return, also one with ``content=``,
        and does the same with it. Return it from the handler as well: it isn't
        sent again. Middlewares see it only then, too late to change it.

        >>> async def order(request: AsyncRequest) -> Response:
        ...     response = json_response({"accepted": True}, status=202)
        ...     await request.respond(response)
        ...     await send_confirmation()
        ...     return response

        Until the handler returns, the request counts as running: for
        ``stop()``, for ``max_requests_per_client`` and for the access log,
        which tells the time of both. An error from then on is logged and
        changes nothing for the client. Read the request's body before.

        :class:`InvalidRequestError`: a response was started already.
        :class:`ConnectionClosedError`: the request was aborted, or the client
        left while a response with ``content=`` was sent. A client that is
        gone doesn't have to be noticed. A response that fails half-way is
        aborted: the client never takes it for a complete one.
        """
        self._begin_respond(response)
        try:
            await response._send_async(self)
        except BaseException:
            self._respond_failed(response)
            raise
        self._responded(response)

    async def iter_chunks(self) -> AsyncIterator[bytes]:
        """Stream the body as it arrives (consumes it, unless :meth:`read` kept it already)."""
        if self._body is not None:
            if self._body:
                yield self._body
            return
        content = self.content
        while chunk := await content.readany():
            yield chunk

    async def save_body(
        self,
        path: StrPath,
        *,
        max_size: int | None = None,
        replace: bool = False,
        digest: Digest | None = None,
    ) -> int:
        """Write the body to the new file ``path`` as it arrives; returns its size in bytes.

        The file appears under its name once it is complete: until then it is
        a hidden file (``.wirehawk-*.part``) in the same directory, removed if
        this fails or is cancelled, for example because the client left.

        More than ``max_size`` bytes raise :class:`HTTPRequestEntityTooLarge`,
        as does more than :attr:`max_body_size`; a larger ``Content-Length``
        does so before the body is read. If ``path`` exists, that is a
        ``FileExistsError``, or with ``replace`` the new file takes its place
        and its permission bits; if this is cancelled during that last step, it can
        be done already.
        Other errors of the file system, such as a full disk, are an ``OSError``.

        ``digest``: a hash object such as ``hashlib.sha256()``, updated with
        what is written, so the saved file need not be read again. Use a new one
        for each file: after an error it has a part of the data.

        The body is not kept, unless :meth:`read` did already. After reads
        from :attr:`content` the rest is saved; if there is none, that is a
        ``RuntimeError``.
        """
        if self._body is not None:
            return await save_async(
                AsyncBodyReader._buffered(self._body).readany, path, max_size, replace, digest=digest
            )
        return await save_async(self.content.readany, path, max_size, replace, digest=digest, declared=self._to_save())

    async def multipart(
        self,
        *,
        max_parts: int = DEFAULT_MAX_PARTS,
        max_part_headers: int = DEFAULT_MAX_PART_HEADERS,
        max_part_header_size: int = DEFAULT_MAX_PART_HEADER_SIZE,
    ) -> AsyncMultipartReader:
        """A streaming reader of a ``multipart/*`` body (``reader.next()`` → parts).

        :class:`MultipartError` (a 400 :class:`HTTPBadRequest`) for another
        content type, a missing or invalid boundary and, while reading, a
        malformed body or more than ``max_parts`` parts, ``max_part_headers``
        headers or ``max_part_header_size`` header bytes in a part.
        """
        boundary = self._multipart_boundary()
        stream = AsyncBodyReader._buffered(self._body) if self._body is not None else self.content
        return AsyncMultipartReader(
            stream,
            boundary,
            max_parts=max_parts,
            max_part_headers=max_part_headers,
            max_part_header_size=max_part_header_size,
        )

    async def websocket(
        self,
        *,
        subprotocols: Sequence[str] = (),
        config: WebSocketConfig | None = None,
        headers: HeadersInput = None,
    ) -> AsyncWebSocket:
        """Accept a WebSocket upgrade (HTTP/1.1 Upgrade, or extended CONNECT on HTTP/2 and HTTP/3).

        ``subprotocols`` lists the subprotocols this server speaks, in order of
        preference; the first one the client offered is selected. ``config``
        replaces the application's ``ServerConfig.websocket``, except for its
        ``allowed_origins`` and ``require_origin`` where it has none of its own.
        ``headers`` are sent with the acceptance; pairs can repeat a name, such as ``Set-Cookie``.
        """
        hs = WebSocketHandshake.negotiate(self, subprotocols, config, headers)
        native = await self._channel.accept_websocket(hs.response_headers, hs.options)
        ws = AsyncWebSocket(
            native,
            self._channel._bridge,
            subprotocol=hs.subprotocol,
            extensions=hs.extensions,
            codec=self._config.json,
        )
        self._accepted(ws)
        return ws


class SyncRequest(Request):
    """The request passed to plain ``def`` handlers; all I/O blocks the calling thread."""

    __slots__ = ("_origin",)
    _channel: SyncChannel
    _content: SyncBodyReader | None

    def __init__(
        self,
        channel: SyncChannel,
        app: Application,
        match_info: MatchInfo,
        parts: tuple[str, str, str] | None = None,
        origin: AsyncRequest | None = None,
    ) -> None:
        super().__init__(channel, app, match_info, parts)
        #: The async request that this is the blocking view of. They share the body and the headers.
        self._origin = origin
        if origin is not None:
            self._config, self._prepare, self._server = origin._config, origin._prepare, origin._server
            self._state = origin.state  # created here so both share one dict
            self._body = origin._body
            self._headers = origin._headers

    @property
    def headers(self) -> Headers:
        # One object with the request that the middlewares have: what they change in it, this one has to show.
        if self._headers is None:
            origin = self._origin
            if origin is None:
                return super().headers
            self._headers = origin.headers
        return self._headers

    @property
    def raw_headers(self) -> list[tuple[bytes, bytes]]:
        origin = self._origin
        return super().raw_headers if origin is None else origin.raw_headers

    @property
    def content(self) -> SyncBodyReader:
        """The body as a blocking stream (see :attr:`AsyncRequest.content`)."""
        if self._content is None:
            origin = self._origin
            self._content = SyncBodyReader(self._channel, None if origin is None else origin.content._at)
        return self._content

    def _reader(self) -> BodyReader:
        return self.content

    def read(self) -> bytes:
        if self._body is None:
            origin = self._origin
            if origin is not None and origin._body is not None:  # a middleware that gave up on this handler read it
                self._body = origin._body
                return self._body
            self._body = self.content.read()
            if origin is not None:  # a ProxyResponse, or the handler after a guard, uses it
                origin._body = self._body
        return self._body

    def text(self) -> str:
        return self.read().decode(self._text_codec(), errors="replace")

    def json(self) -> Any:
        return self._json(self.read())

    def post(self) -> FormData:
        return self._form(self.read())

    def wait_disconnected(self, timeout: float | None = None) -> bool:
        """Block until the client goes away (see :meth:`AsyncRequest.wait_disconnected`).

        With ``timeout`` it is a pause that ends early when nobody waits for the response any more:

        >>> while not request.wait_disconnected(timeout=1):
        ...     response.write(reading())
        """
        return self._channel.wait_disconnected(None if timeout is None else check_timeout("timeout", timeout))

    def respond(self, response: StreamResponse) -> None:
        """Send the complete ``response`` now, while the handler goes on (see :meth:`AsyncRequest.respond`).

        The handler keeps its thread until it returns.
        """
        self._begin_respond(response)
        try:
            response._send_sync(self)
        except BaseException:
            self._respond_failed(response)
            raise
        self._responded(response)

    def iter_chunks(self) -> Iterator[bytes]:
        if self._body is not None:
            if self._body:
                yield self._body
            return
        yield from self.content.iter_any()

    def save_body(
        self,
        path: StrPath,
        *,
        max_size: int | None = None,
        replace: bool = False,
        digest: Digest | None = None,
    ) -> int:
        """Write the body to the new file ``path`` as it arrives (see :meth:`AsyncRequest.save_body`)."""
        kept = self._body
        if kept is None and self._origin is not None:
            kept = self._origin._body
        if kept is not None:
            return save_sync(SyncBodyReader._buffered(kept).readany, path, max_size, replace, digest=digest)
        return save_sync(self.content.readany, path, max_size, replace, digest=digest, declared=self._to_save())

    def multipart(
        self,
        *,
        max_parts: int = DEFAULT_MAX_PARTS,
        max_part_headers: int = DEFAULT_MAX_PART_HEADERS,
        max_part_header_size: int = DEFAULT_MAX_PART_HEADER_SIZE,
    ) -> SyncMultipartReader:
        """A blocking streaming reader of a ``multipart/*`` body (see :meth:`AsyncRequest.multipart`)."""
        boundary = self._multipart_boundary()
        stream = SyncBodyReader._buffered(self._body) if self._body is not None else self.content
        return SyncMultipartReader(
            stream,
            boundary,
            max_parts=max_parts,
            max_part_headers=max_part_headers,
            max_part_header_size=max_part_header_size,
        )

    def websocket(
        self,
        *,
        subprotocols: Sequence[str] = (),
        config: WebSocketConfig | None = None,
        headers: HeadersInput = None,
    ) -> SyncWebSocket:
        hs = WebSocketHandshake.negotiate(self, subprotocols, config, headers)
        native = self._channel.accept_websocket(hs.response_headers, hs.options)
        ws = SyncWebSocket(native, subprotocol=hs.subprotocol, extensions=hs.extensions, codec=self._config.json)
        self._accepted(ws)
        return ws
