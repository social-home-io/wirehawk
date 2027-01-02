"""Protocol-independent client logic shared by SyncClient and AsyncClient.

Everything here is sans-I/O: request building, cookie handling, proxy
selection, the redirect/auth state machine (`_flow` driven by `SendFlow`),
connect-retry backoff, WebSocket handshake preparation and pool lifetime.
The sync and async clients only differ in how they wait for the native pool.
"""

from __future__ import annotations

import functools
import inspect
import threading
import time
import warnings
import weakref
from collections.abc import Awaitable, Callable, Generator, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any, ClassVar, Final, Self, TypeAlias, TypedDict, Unpack
from urllib.parse import urlsplit

from wirehawk import _core
from wirehawk._runtime import abandon_after_fork, on_fork_child
from wirehawk.exceptions import (
    AddressBlockedError,
    ConnectError,
    ConnectionClosedError,
    ConnectTimeout,
    InvalidRequestError,
    TotalTimeout,
    WebSocketHandshakeError,
)
from wirehawk.http import URL, Headers, HeadersInput, QueryParams
from wirehawk.http.cookies import iter_cookie_pairs
from wirehawk.http.url import _shown
from wirehawk.json import JSONCodec
from wirehawk.websocket import WebSocket, WebSocketConfig

from ._dns import DNSCache
from ._pool import ConnectionPool, ConnectionPoolOptions, PoolGroup
from ._upload import Content, UploadBody
from .addresses import (
    AddressZone,
    IPAddress,
    address_zone,
    literal_address,
    normalize_address,
)
from .auth import Auth, BasicAuth, BearerAuth, DigestAuth, FunctionAuth, NoAuth
from .config import (
    NO_TIMEOUT,
    ClientConfig,
    HTTPVersion,
    ProxyConfig,
    RedirectConfig,
    RedirectZones,
    RetryConfig,
    Timeout,
    resolve_config,
)
from .cookies import CookieJar
from .encoding import FilesInput, RequestBodyEncoder
from .interceptor import _state
from .models import REDIRECT_STATUSES, Request, Response, TooManyRedirects, _ForwardRequest
from .resolver import NativeResolver

if TYPE_CHECKING:
    from wirehawk._runtime.bridge import LoopBridge


__all__ = [
    "USE_CLIENT_DEFAULT",
    "AuthArg",
    "AuthInput",
    "Client",
    "ClientOptions",
    "FollowArg",
    "RequestKwargs",
    "SendFlow",
    "TimeoutArg",
    "UseClientDefault",
    "WebSocketOpen",
]


class UseClientDefault:
    """Sentinel: fall back to the client's configured value."""

    _instance: UseClientDefault | None = None

    def __new__(cls) -> UseClientDefault:
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __repr__(self) -> str:
        return "USE_CLIENT_DEFAULT"


USE_CLIENT_DEFAULT: Final = UseClientDefault()

#: ``auth=``: an :class:`Auth`, a ``(username, password)`` pair (Basic) or a
#: ``callable(request) -> request`` (wrapped in :class:`FunctionAuth`), which
#: may be ``async def`` for :class:`~wirehawk.client.AsyncClient`.
AuthInput = Auth | tuple[str, str] | Callable[[Request], Request] | Callable[[Request], Awaitable[Request]] | None
AuthArg = AuthInput | UseClientDefault
TimeoutArg = Timeout | float | None | UseClientDefault
FollowArg = bool | UseClientDefault


class RequestKwargs(TypedDict, total=False):
    """Keyword arguments of ``request()``, ``stream()`` and the verb helpers (``get()``, ...).

    Mirrors the keyword-only parameters of ``SyncClient.request`` / ``AsyncClient.request``.
    """

    params: QueryParams
    headers: HeadersInput
    content: Content | None
    data: Mapping[str, Any] | None
    files: FilesInput | None
    json: Any
    cookies: Mapping[str, str] | None
    auth: AuthArg
    timeout: TimeoutArg
    follow_redirects: FollowArg
    http_version: HTTPVersion | None
    fresh_connection: bool


class ClientOptions(ConnectionPoolOptions, total=False):
    """Keyword options of ``SyncClient(...)`` / ``AsyncClient(...)``.

    Every :class:`~wirehawk.client.ClientConfig` field (overriding the
    ``config`` argument), plus requests-style shortcuts: ``verify`` (bool, or
    a CA file, which also turns verification on and must not be an empty
    path), ``cert`` (a file or ``(cert, key[, password])``), ``timeout`` as
    seconds, ``proxy`` as a URL, ``follow_redirects`` and ``max_redirects``.
    ``verify`` and ``cert`` win over the fields of ``tls``, the last two over
    those of ``redirects``, in whatever order they are given.
    """

    base_url: str | None
    headers: HeadersInput
    timeout: Timeout | float | None
    redirects: RedirectConfig
    retries: RetryConfig
    decompress: bool
    cookie_jar: bool
    user_agent: str | None
    websocket: WebSocketConfig
    json: JSONCodec
    dns_cache_ttl: float | None
    file_chunk_size: int
    # shortcuts
    follow_redirects: bool
    max_redirects: int


#: Headers that belong to the original origin: dropped on any origin change
#: (an explicit Host would otherwise send the old name to the new server).
_STRIP_ON_REDIRECT = ("authorization", "cookie", "host", "proxy-authorization")
#: They set Authorization and nothing else, which a redirect to another origin drops anyway.
_ONLY_AUTHORIZATION = (BasicAuth, BearerAuth, DigestAuth)


def _shown_unix_path(path: object) -> str:
    """A ``ClientConfig.unix_path`` for a message: an abstract name the way ``ss`` and ``lsof`` show it."""
    text = str(path)
    return "@" + text[1:] if text.startswith("\0") else text


def is_async_callable(fn: object) -> bool:
    """Whether ``fn`` is a coroutine function, or an object with such a ``__call__``."""
    while isinstance(fn, functools.partial):
        fn = fn.func
    call = type(fn).__call__ if callable(fn) and not inspect.isfunction(fn) else None
    return inspect.iscoroutinefunction(fn) or (call is not None and inspect.iscoroutinefunction(call))


def check_signed(request: object) -> Request:
    """What an auth flow sends: from an ``auth=`` function, awaited already if the client can."""
    if not isinstance(request, Request):
        if inspect.iscoroutine(request):
            request.close()
        raise TypeError(f"auth must provide a Request, not {type(request).__name__}")
    return request


def _coerce_auth(auth: AuthInput) -> Auth:
    if auth is None:
        return NoAuth()
    if isinstance(auth, Auth):
        return auth
    if isinstance(auth, tuple) and len(auth) == 2:
        return BasicAuth(str(auth[0]), str(auth[1]))
    if callable(auth):
        return FunctionAuth(auth)
    raise TypeError("auth must be an Auth instance, a (username, password) tuple or a callable")


#: Positional arguments of the native ``Pool.request[_sync]`` call.
NativeCall: TypeAlias = tuple[
    str,
    str,
    str,
    int,
    str,
    list[tuple[str, str]],
    "bytes | _core.Upload | _core.ForwardBody | None",
    _core.RequestOptions,
]


class ZoneGuard:
    """``RedirectZones.NO_MORE_PRIVATE`` for one ``send()``: where a redirect may lead.

    A request that no redirect led to is only pinned to its addresses if it goes through a proxy:
    otherwise the connection tells where the response came from.
    """

    __slots__ = ("_client", "_limit", "_source")

    def __init__(self, client: Client) -> None:
        self._client = client
        #: The address the last response came from.
        self._source: str | None = None
        #: After a redirect: where that came from.
        self._limit: AddressZone | None = None

    def pins(self, url: URL) -> bool:
        return self._limit is not None or self._client._proxy_for(url) is not None

    def narrow(self, url: URL, pin: list[str]) -> list[str]:
        """The addresses in ``pin`` to connect to: after a redirect, those that it may lead to."""
        if self._client._proxy_for(url) is not None:
            # One only: a pooled tunnel to another of them would do as well, and nothing tells which it was.
            return self._allowed(url, pin)[:1]
        return self._allowed(url, pin)

    def _allowed(self, url: URL, pin: list[str]) -> list[str]:
        limit = self._limit
        if limit is None:
            return pin
        addresses = [normalize_address(a) for a in pin]
        allowed = [str(a) for a in addresses if address_zone(a) >= limit]
        if not allowed:
            raise AddressBlockedError(url.host, url.effective_port, tuple(addresses), redirect_from=limit.name.lower())
        return allowed

    def answered(self, url: URL, remote: tuple[str, int], pin: list[str] | None) -> None:
        """A response came from ``remote``, which is the proxy if ``url`` has one."""
        self._source = pin[0] if pin is not None and self._client._proxy_for(url) is not None else remote[0]

    def mocked(self) -> None:
        """An interceptor answered. It has no address, so its redirect may lead anywhere."""
        self._source = None

    def redirected(self) -> None:
        if self._source is None:
            self._limit = None
        elif not self._source:  # the connection is gone, and its address with it: the strictest
            self._limit = AddressZone.PUBLIC
        else:
            self._limit = address_zone(normalize_address(self._source))


class SendFlow:
    """Drives :meth:`Client._flow` for one ``send()``: the client only performs the I/O.

    >>> flow = client._begin_send(request, auth, follow)
    >>> while (done := flow.advance(transport(flow.outgoing))) is None:
    ...     pass

    Most requests have no auth and get no redirect. They do without the
    generator, which starts only with the first redirect then.
    """

    __slots__ = ("_auth", "_client", "_flow", "_redirects", "outgoing", "zones")

    def __init__(self, client: Client, request: Request, auth: Auth, redirects: RedirectConfig) -> None:
        self._client = client
        self._auth = auth
        self._redirects = redirects
        self._flow: Generator[Request, Response, Response] | None = None
        #: The request to send next.
        self.outgoing = request
        # With a Unix domain socket no redirect leaves the origin, and no request has an address.
        self.zones = (
            None
            if redirects.zones is RedirectZones.ANY or not redirects.follow or client.config.unix_path is not None
            else ZoneGuard(client)
        )
        if type(auth) is not NoAuth:
            self._start()

    def _start(self) -> Generator[Request, Response, Response]:
        flow = self._flow = self._client._flow(self.outgoing, self._auth, self._redirects, self.zones)
        self.outgoing = next(flow)
        return flow

    @property
    def signed(self) -> bool:
        """Whether :attr:`outgoing` may come from an ``auth=`` function, which can return anything."""
        return self._flow is not None and type(self._auth) is not NoAuth

    def advance(self, response: Response) -> Response | None:
        """Feed the response to :attr:`outgoing`; the final response, or ``None`` to send :attr:`outgoing` next."""
        flow = self._flow
        if flow is None:
            if response.status_code not in REDIRECT_STATUSES:
                return response
            flow = self._start()  # without auth it yields the request that was sent
        try:
            self.outgoing = flow.send(response)
        except StopIteration as done:
            final: Response = done.value
            return final
        except BaseException:
            # TooManyRedirects, a refused redirect scheme, an auth flow error:
            # nobody gets this (streamed) response, so free its pool slot now.
            response._close()
            raise
        response._close()  # superseded (redirect / auth retry): free its stream before the next send
        return None


@dataclass(frozen=True, slots=True)
class WebSocketOpen:
    """A prepared WebSocket opening handshake (shared by both clients)."""

    pool: _core.Pool
    target: URL
    #: ``target`` as http(s): what the pool and the address vetting see.
    url: URL
    headers: list[tuple[str, str]]
    options: _core.RequestOptions
    ws_options: _core.WsOptions
    subprotocols: Sequence[str]
    #: Of a handshake a server passes on: ends it when the client of that server leaves.
    forward: _core.ForwardBody | None = None

    @property
    def native_args(self) -> tuple[str, str, int, str, list[tuple[str, str]], _core.RequestOptions, _core.WsOptions]:
        """Positional arguments of the native ``Pool.websocket[_sync]`` call."""
        t = self.target
        return (t.scheme, t.host, t.effective_port, t.target, self.headers, self.options, self.ws_options)

    def with_options(
        self, options: _core.RequestOptions
    ) -> tuple[str, str, int, str, list[tuple[str, str]], _core.RequestOptions, _core.WsOptions]:
        """:attr:`native_args` with other request options (the connect budget after a lookup)."""
        t = self.target
        return (t.scheme, t.host, t.effective_port, t.target, self.headers, options, self.ws_options)

    def check_subprotocol(self, native_ws: _core.WebSocket, protocol: str | None) -> None:
        """Abort and raise when the server picked a subprotocol that was not offered."""
        if self.subprotocols and protocol and protocol not in self.subprotocols:
            native_ws.abort()
            raise WebSocketHandshakeError(f"server selected unexpected subprotocol {protocol!r}")


class _Defaults:
    """Protect the shared pool across independent sync and async client lifetimes."""

    lock: ClassVar[threading.Lock] = threading.Lock()
    pool: ClassVar[ConnectionPool | None] = None
    # A finalizer that cannot take the lock must not leave a phantom user.
    users: ClassVar[weakref.WeakSet[Client]] = weakref.WeakSet()


#: Live clients, reset in a fork() child (see Client._after_fork).
_clients: weakref.WeakSet[Client] = weakref.WeakSet()


@on_fork_child
def _reset_clients_after_fork() -> None:
    _Defaults.lock = threading.Lock()
    for client in list(_clients):
        client._after_fork()


class Client:
    """The common base of :class:`~wirehawk.client.SyncClient` and :class:`~wirehawk.client.AsyncClient`.

    It holds everything that doesn't depend on the form: the configuration
    (:attr:`config`), :attr:`auth`, :attr:`cookies`, :attr:`headers`,
    :attr:`base_url`, :meth:`build_request`, :meth:`clear_dns_cache` and
    :attr:`is_closed`. Sending, streaming, WebSockets and closing block in
    ``SyncClient`` and are awaited in ``AsyncClient``, so they live only there.
    Use ``Client`` in annotations that accept either form; it cannot be
    instantiated itself.
    """

    #: For how many origins the proxy of the environment is remembered.
    _MAX_ENV_PROXIES: ClassVar[int] = 4096
    #: Which form sends requests; for code that takes either one.
    _is_async: ClassVar[bool]

    def __init__(
        self,
        config: ClientConfig | None = None,
        *,
        pool: ConnectionPool | None = None,
        auth: AuthInput = None,
        cookies: Mapping[str, str] | None = None,
        **overrides: Unpack[ClientOptions],
    ) -> None:
        if type(self) is Client:
            raise TypeError(
                "Client is the common base of the two client forms; use SyncClient (blocking) or AsyncClient (asyncio)"
            )
        if pool is not None and config is None:
            config = pool._config
        self.config: ClientConfig = resolve_config(config, overrides)
        if pool is not None:
            pool._validate(self.config)
        cfg = self.config
        if not self._is_async:
            for name, function in (("resolver", cfg.resolver), ("address_filter", cfg.address_filter)):
                if function is not None and is_async_callable(function):
                    raise TypeError(f"an async {name} needs AsyncClient; {type(self).__name__} calls it synchronously")
        self.auth: Auth = self._check_auth(_coerce_auth(auth))
        if isinstance(cookies, bool):
            raise TypeError("cookies= takes the initial cookies (a mapping); use cookie_jar=False to disable the jar")
        if cookies and not cfg.cookie_jar:
            raise ValueError("cookies= needs the cookie jar: it cannot be combined with cookie_jar=False")
        self.cookies = CookieJar(cookies)
        self.base_url: URL | None = URL.parse(cfg.base_url) if cfg.base_url else None
        if self.base_url is not None:
            self.cookies.bind(self.base_url)  # domain-less cookies belong to base_url's origin
        self.headers: Headers = cfg.default_headers()
        self._encoder = RequestBodyEncoder(cfg.json)
        self._pool = pool if pool is not None else ConnectionPool(cfg)
        self._owns_pool = pool is None
        self._options_cache: dict[tuple[Any, ...], _core.RequestOptions] = {}
        self._shared_default = False
        self._closed = False
        self._sockets: set[WebSocket] = set()
        self._sockets_prune_at = 16  # drop the closed ones when there are this many
        self._socket_lock = threading.RLock()  # the garbage collector may run a finalizer that closes the client
        self._env_proxies: dict[tuple[str, str, int], ProxyConfig | None] = {}
        #: Whether the proxies of the environment apply. Not over a Unix domain socket:
        #: they are set for the network, and the socket is on this machine.
        self._env_proxy = cfg.trust_env and cfg.unix_path is None
        self._bridge: LoopBridge | None = None  # last event loop bridge (async client)
        #: WebSocket handshakes that somebody awaits, by event loop (async client).
        self._handshakes: dict[LoopBridge, set[_core.RequestHandle]] = {}
        self._default_options: list[_core.RequestOptions | None] = [None, None]  # [stream=False, True]
        #: Resolve and vet in Python, then pin the native connect (see addresses.py).
        #: A NativeResolver alone resolves inside the native connect instead (resolver.py).
        self._pinning = cfg.address_filter is not None or (
            cfg.resolver is not None and not isinstance(cfg.resolver, NativeResolver)
        )
        self._dns_cache = DNSCache(cfg.dns_cache_ttl)
        _clients.add(self)

    def _after_fork(self) -> None:
        abandon_after_fork(self._sockets)
        self._sockets = set()
        self._sockets_prune_at = 16
        self._socket_lock = threading.RLock()
        abandon_after_fork(self._bridge)
        self._bridge = None
        abandon_after_fork(self._handshakes)
        self._handshakes = {}

    @classmethod
    def _for_helpers(cls) -> Self:
        """The two module clients jointly own one pool, until both close."""
        with _Defaults.lock:
            if _Defaults.pool is None:
                _Defaults.pool = ConnectionPool()
            client = cls(pool=_Defaults.pool)
            client._shared_default = True
            _Defaults.users.add(client)
            return client

    @property
    def is_closed(self) -> bool:
        return self._closed or self._pool._closed

    # ------------------------------------------------------- request build
    def _merge_url(self, url: str | URL) -> URL:
        parsed = URL.parse(url)
        if not parsed.is_absolute:
            if self.base_url is None:
                raise InvalidRequestError(f"relative URL {_shown(str(url))} without base_url")
            if parsed.username or parsed.password:  # "//user:pw@host/x": they would end up in the path
                raise InvalidRequestError(
                    "a relative URL must not hold credentials (//user:password@host/...); "
                    "pass them in an Authorization header or with auth="
                )
            # base_url acts as a prefix: base "/api" + "users" -> "/api/users"
            base = self.base_url
            joined = base.path.rstrip("/") + "/" + str(url).lstrip("/")
            parsed = URL.parse(f"{base.scheme}://{base.netloc}{joined}")
        if parsed.scheme not in ("http", "https"):
            raise InvalidRequestError(f"unsupported URL scheme: {parsed.scheme!r}")
        return parsed

    def build_request(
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
        json_given: bool = False,
        cookies: Mapping[str, str] | None = None,
        timeout: Timeout | float | None | UseClientDefault = USE_CLIENT_DEFAULT,
        http_version: HTTPVersion | None = None,
        fresh_connection: bool = False,
    ) -> Request:
        """Create a :class:`Request` with client defaults merged in."""
        target = self._merge_url(url)
        if params is not None:
            target = target.with_query(params)
        merged = self.headers.copy()
        if headers is not None:
            merged.update(headers)
        body = self._encoder.encode(
            content=content, data=data, json=json, files=files, json_given=json_given or json is not None
        )
        if body.content_type and "content-type" not in merged:
            merged["Content-Type"] = body.content_type
        if cookies:
            extra = "; ".join(f"{k}={v}" for k, v in cookies.items())
            existing = merged.get("cookie")
            merged["Cookie"] = f"{existing}; {extra}" if existing else extra
        if target.username or target.password:
            if "authorization" not in merged:  # an explicit header wins
                merged["Authorization"] = BasicAuth(target.username, target.password).header
            target = target.without_credentials()
        return Request(  # by position, which is measurably faster for a dataclass
            method,
            target.without_fragment(),
            merged,
            body.content,
            None if isinstance(timeout, UseClientDefault) else Timeout.of(timeout),
            http_version,
            fresh_connection,
        )

    # ----------------------------------------------------------- transport
    def _proxy_for(self, url: URL) -> ProxyConfig | None:
        if self.config.proxy is not None:
            return self.config.proxy
        if self._env_proxy:
            # Environment proxies are resolved once per (scheme, host, port) per client.
            key = (url.scheme, url.host, url.effective_port)
            try:
                return self._env_proxies[key]
            except KeyError:
                proxy = ProxyConfig.from_environment(url.scheme, url.host, url.effective_port)
                if len(self._env_proxies) >= self._MAX_ENV_PROXIES:
                    self._env_proxies = {}  # not emptied in place: other threads may use it
                self._env_proxies[key] = proxy
                return proxy
        return None

    def _intercepts(self, request: Request) -> bool:
        """An interceptor (a mock) answers ``request``: it needs the complete body as ``content``."""
        interceptor = _state.active
        return interceptor is not None and interceptor._intercepts(self, request)

    def _pool_for(self, url: URL, stream: bool = False, alone: bool = False) -> _core.Pool:
        if self.is_closed:
            raise RuntimeError("client is closed")
        return self._pool._pick(self._proxy_for(url), url, stream, alone)

    def _pool_now(self, request: Request, stream: bool = False) -> _core.Pool:
        """The pool for a request that is being sent; the client may be closed meanwhile."""
        try:
            return self._pool_for(request.url, stream, request.fresh_connection)
        except RuntimeError:
            self._check_not_closed()
            raise

    def _check_not_closed(self) -> None:
        """For a request that is being sent, a redirect or retry included. A new one raises ``RuntimeError``."""
        if self.is_closed:
            raise ConnectionClosedError("client is closed") from None

    def _wire_headers(self, request: Request) -> list[tuple[str, str]]:
        """The header list to send: ``request.headers`` plus the jar's cookies (``request`` is not modified).

        Cookies given explicitly (``cookies=`` / a ``Cookie`` header) come
        first and win over jar cookies of the same name. The first request
        binds the jar, before any redirect. ``http://./`` does so too, although
        a lookup of it doesn't.
        """
        raw = request.headers.raw()
        if not self.config.cookie_jar or isinstance(request, _ForwardRequest):
            return raw
        if self.cookies.origin is None and request.url.host:  # once bound, no lock is taken here
            self.cookies.bind(request.url)
        jar = self.cookies.cookies_for(request.url)
        if not jar:
            return raw
        explicit = request.headers.get_all("cookie")
        if not explicit:
            return [*raw, ("Cookie", "; ".join(f"{c.name}={c.value}" for c in jar))]
        given = "; ".join(explicit)
        names = {name for name, _ in iter_cookie_pairs(given)}
        extra = "; ".join(f"{c.name}={c.value}" for c in jar if c.name not in names)
        merged = f"{given}; {extra}" if extra else given
        return [(n, v) for n, v in raw if n.lower() != "cookie"] + [("Cookie", merged)]

    def _intercepted_request(self, request: Request) -> Request:
        """``request`` as it goes on the wire (jar cookies included), for an interceptor."""
        wire = self._wire_headers(request)
        if wire is request.headers.raw():
            return request
        return replace(request, headers=Headers._from_list(wire))

    def _options(self, request: Request, stream: bool) -> _core.RequestOptions:
        if (
            request.timeout is None
            and request.http_version is None
            and not request.fresh_connection
            and not isinstance(request, _ForwardRequest)
        ):
            opts = self._default_options[stream]
            if opts is not None:
                return opts
            opts = self._default_options[stream] = self._build_options(request, stream)
            return opts
        return self._build_options(request, stream)

    def _build_options(self, request: Request, stream: bool) -> _core.RequestOptions:
        timeout = request.timeout or self.config.timeout
        version = request.http_version if request.http_version is not None else self.config.http_version
        limits = self.config.limits
        decompress = self.config.decompress and not isinstance(request, _ForwardRequest)
        key = (
            timeout,
            stream,
            int(version),
            request.fresh_connection,
            decompress,
            limits.max_response_body,
            limits.max_decompressed_body,
        )
        opts = self._options_cache.get(key)
        if opts is None:
            opts = _core.RequestOptions()
            timeout.apply(opts)
            opts.stream = stream
            opts.decompress = decompress
            opts.max_body_size = limits.max_response_body
            opts.max_decoded_size = limits.max_decompressed_body
            opts.version = int(version)
            opts.fresh_connection = request.fresh_connection
            if len(self._options_cache) < 64:
                self._options_cache[key] = opts
        return opts

    def _native_call(self, request: Request, stream: bool) -> NativeCall:
        url = request.url
        content = request.content
        body: bytes | _core.Upload | _core.ForwardBody | None
        if isinstance(content, UploadBody):
            content.prepare(request.headers, self.config.file_chunk_size)
            body = _core.Upload()
        elif isinstance(request, _ForwardRequest) and request.forward_body is not None:
            body = request.forward_body
        else:
            body = content
        return (
            request.method,
            url.scheme,
            url.host,
            url.effective_port,
            url.target,
            self._wire_headers(request),
            body,
            self._options(request, stream),
        )

    # ------------------------------------------- address vetting / pinning
    def clear_dns_cache(self, host: str | None = None) -> None:
        """Forget this client's cached answer for ``host`` (as in URLs, e.g. ``"example.com"``), or all of them.

        Only this client's cache (``ClientConfig.dns_cache_ttl``); other
        clients keep theirs. Lookups running now are not stored afterwards.
        """
        self._dns_cache.clear(host)

    def _literal(self, url: URL) -> list[IPAddress] | None:
        """The address of an IP-literal host (no lookup); ``None`` when the host is a name to resolve."""
        literal = literal_address(url.host)
        if literal is not None:
            return [literal]
        proxy = self._proxy_for(url)
        if proxy is not None and urlsplit(proxy.normalized_url).scheme.lower() == "socks5h":
            # The proxy would resolve the name itself: nothing local could vet
            # (or pin) the address it connects to. (An IP literal is fine.)
            raise InvalidRequestError(
                "a socks5h:// proxy resolves host names remotely, so address_filter, resolver and RedirectZones "
                "cannot check them; "
                "use socks5:// (resolved and pinned locally)"
            )
        return None

    def _native_answer(self, url: URL, addresses: list[str], started_ns: int) -> tuple[IPAddress, ...]:
        """An :class:`NativeResolver` answer for ``url``'s host, stored in this client's DNS cache.

        ``started_ns``: ``time.monotonic_ns()`` no later than the (possibly
        shared) lookup started, see :meth:`DNSCache.put`.
        """
        answer = tuple(normalize_address(a) for a in addresses)
        self._dns_cache.put(url.host, answer, started_ns)
        return answer

    @staticmethod
    def _check_lookup_deadline(url: URL, deadline: float | None, connect_deadline: float) -> None:
        """A blocking resolver may return after both deadlines. The earlier one wins."""
        if deadline is not None and deadline < connect_deadline and time.monotonic() >= deadline:
            raise TotalTimeout("total timeout") from ConnectTimeout(f"timed out resolving or checking {url.host}")

    @staticmethod
    def _charge_lookup(url: URL, options: _core.RequestOptions, elapsed: float) -> _core.RequestOptions:
        """``options`` with the time spent resolving taken off the connect budget."""
        if elapsed < 0.001:
            return options  # cached answer or IP literal: keep the shared options object
        remaining = options.connect_timeout - elapsed
        if remaining <= 0:
            raise ConnectTimeout(f"timed out resolving or checking {url.host}")
        charged = options.copy()
        charged.connect_timeout = remaining
        return charged

    @staticmethod
    def _resolver_error(url: URL, exc: OSError) -> ConnectError:
        return ConnectError(f"cannot resolve {url.host}: {exc.strerror or exc}")

    # -------------------------------------------------------- total timeout
    def _deadline(self, request: Request) -> float | None:
        """The ``time.monotonic()`` by which the whole ``send()`` must finish (``Timeout.total``)."""
        total = (request.timeout or self.config.timeout).total
        return None if total is None else time.monotonic() + min(total, NO_TIMEOUT)

    @staticmethod
    def _remaining(deadline: float, cause: BaseException | None = None) -> float:
        """Seconds left until ``deadline``; raises :class:`TotalTimeout` once it passed.

        ``cause``: the last failure of a retry loop the deadline ends (a
        :class:`~wirehawk.ConnectError`), kept as ``__cause__``.
        """
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TotalTimeout("total timeout") from cause
        return remaining

    @staticmethod
    def _with_total(args: NativeCall, remaining: float) -> NativeCall:
        """``args`` of :meth:`_native_call` with the native deadline set to ``remaining`` seconds.

        The options are copied (natively, every field): the cached ones are
        shared by other requests.
        """
        options = args[7].copy()
        options.total_timeout = remaining
        return (*args[:7], options)

    def _store_cookies(self, response: Response) -> None:
        if (
            self.config.cookie_jar
            and response._native.has_header("set-cookie")
            and not isinstance(response.request, _ForwardRequest)
        ):
            set_cookie = response.headers.get_all("set-cookie")
            if set_cookie:
                self.cookies.extract(response.request.url, set_cookie)

    # ----------------------------------------------- redirects + auth flow
    def _resolve_redirects(self, follow: bool | UseClientDefault) -> RedirectConfig:
        redirects = self.config.redirects
        if isinstance(follow, UseClientDefault) or follow == redirects.follow:
            return redirects
        return replace(redirects, follow=follow)

    @staticmethod
    def _redirect_request(request: Request, response: Response) -> Request:
        location = response.headers["location"]
        # Neither the server's userinfo nor what a relative Location inherits
        # from a hand-built URL is ever used or kept.
        url = request.url.join(location).without_credentials()
        if url.scheme not in ("http", "https"):
            raise InvalidRequestError(f"refusing redirect to {url.scheme!r} URL")
        method = request.method
        status = response.status_code
        if (status == 303 and method != "HEAD") or (status in (301, 302) and method == "POST"):
            method = "GET"
        headers = request.headers.copy()
        content = request.content
        if method != request.method:
            content = None
            for h in ("content-type", "content-length", "content-encoding", "transfer-encoding"):
                headers.pop(h, None)
        if url.origin != request.url.origin:
            # Explicit credentials, cookies and Host belong to the original
            # origin; jar cookies are matched against the new URL when it is sent.
            for h in _STRIP_ON_REDIRECT:
                headers.pop(h, None)
        return replace(request, method=method, url=url.without_fragment(), headers=headers, content=content)

    def _flow(
        self, request: Request, auth: Auth, redirects: RedirectConfig, zones: ZoneGuard | None = None
    ) -> Generator[Request, Response, Response]:
        """Sans-I/O driver: yields requests to send, receives responses (all of the client's form)."""
        history: list[Response] = []
        no_auth = type(auth) is NoAuth
        # Any other may add or change what it likes. It gets a copy, so that a redirect starts
        # from the request without that: nobody knows which of its headers are secret.
        on_copy = type(auth) not in _ONLY_AUTHORIZATION
        auth_origin = request.url.origin
        while True:
            # Credentials belong to the origin they were given for: never run
            # the auth flow for a redirect target on another scheme/host/port.
            if not no_auth and request.url.origin != auth_origin:
                no_auth = True
            if no_auth:  # fast path: no auth generator
                response = yield request
            else:
                auth_gen = auth.auth_flow(request._copy() if on_copy else request)
                outgoing = next(auth_gen)
                while True:
                    response = yield outgoing
                    try:
                        outgoing = auth_gen.send(response)
                    except StopIteration:
                        break
            if not redirects.follow or not response.is_redirect:
                response.history = history
                return response
            if len(history) >= redirects.max_redirects:
                raise TooManyRedirects(f"exceeded {redirects.max_redirects} redirects")
            history.append(response)
            origin = request.url.origin
            request = self._redirect_request(request, response)
            if zones is not None:
                zones.redirected()
            if self.config.unix_path is not None and request.url.origin != origin:
                # Every connection of this client goes to the socket, so the
                # other origin can't be asked. Sending the request to the socket
                # anyway (as aiohttp's UnixConnector does) would hand a request
                # meant for another server to the local service, and present
                # that service's answer as the other origin's.
                scheme, host, port = request.url.origin
                raise InvalidRequestError(
                    f"refusing redirect to another origin ({scheme}://{host}:{port}): this client only connects to the "
                    f"Unix domain socket {_shown_unix_path(self.config.unix_path)}; "
                    "pass follow_redirects=False and handle the redirect with a client for that origin"
                )

    def _effective_auth(self, auth: AuthInput | UseClientDefault) -> Auth:
        return self.auth if isinstance(auth, UseClientDefault) else self._check_auth(_coerce_auth(auth))

    def _check_auth(self, auth: Auth) -> Auth:
        if not self._is_async and isinstance(auth, FunctionAuth) and is_async_callable(auth.func):
            raise TypeError(f"an async auth function needs AsyncClient; {type(self).__name__} calls it synchronously")
        return auth

    # ---------------------------------------------------------------- sending
    def _build_from(self, method: str, url: str | URL, options: RequestKwargs) -> Request:
        """:meth:`build_request` from :class:`RequestKwargs` (``stream()``)."""
        return self.build_request(
            method,
            url,
            params=options.get("params"),
            headers=options.get("headers"),
            content=options.get("content"),
            data=options.get("data"),
            files=options.get("files"),
            json=options.get("json"),
            cookies=options.get("cookies"),
            timeout=options.get("timeout", USE_CLIENT_DEFAULT),
            http_version=options.get("http_version"),
            fresh_connection=options.get("fresh_connection", False),
        )

    def _begin_send(self, request: Request, auth: AuthArg, follow_redirects: FollowArg) -> SendFlow:
        if self.is_closed:
            raise RuntimeError("client is closed")
        auth_obj = self._effective_auth(auth)
        return SendFlow(self, request, auth_obj, self._resolve_redirects(follow_redirects))

    def _connect_backoff(self) -> Iterator[float]:
        """Delays before each connect retry (``RetryConfig``), doubling every time.

        Created on the first connect failure only (keeps it off the hot path).
        """
        retries = self.config.retries
        delay = retries.backoff_factor
        for _ in range(retries.connect_retries):
            yield delay
            delay *= 2

    # ------------------------------------------------------------ websocket
    def _ws_target(self, url: str | URL) -> URL:
        """``ws://`` / ``wss://`` as given; http(s) and relative URLs are mapped (``_merge_url`` checks them)."""
        parsed = URL.parse(url)
        if parsed.scheme in ("ws", "wss") and parsed.is_absolute:
            return parsed
        parsed = self._merge_url(parsed if parsed.is_absolute else url)
        return replace(parsed, scheme="wss" if parsed.scheme == "https" else "ws")

    def _register_socket(self, ws: WebSocket) -> None:
        with self._socket_lock:
            # The native read keeps the session alive even if the caller
            # drops the Python wrapper. Retain open sessions until close. One
            # that ends while nobody uses it any more stays until a clean-up.
            if len(self._sockets) >= self._sockets_prune_at:  # not each time: that takes all of them
                self._sockets.difference_update({s for s in self._sockets.copy() if s.closed})
                self._sockets_prune_at = 16 + len(self._sockets) * 5 // 4
            self._sockets.add(ws)
            ws._on_end = weakref.WeakMethod(self._forget_socket)
            if self.is_closed:  # checked last: see _socket_lock
                ws._native.abort()
                ws._ended()
                raise ConnectionClosedError("client is closed")

    def _forget_socket(self, ws: WebSocket) -> None:
        # Not under _socket_lock: the garbage collector may run a finalizer that
        # ends a WebSocket in the thread that holds it.
        self._sockets.discard(ws)
        self._sockets_prune_at = min(self._sockets_prune_at, 16 + len(self._sockets) * 5 // 4)

    def _take_sockets(self) -> set[WebSocket]:
        with self._socket_lock:
            sockets, self._sockets = self._sockets, set()
            return sockets

    @staticmethod
    def _check_upgrade(response: _core.Response) -> None:
        if response.status != 101:
            raise WebSocketHandshakeError(
                f"websocket handshake rejected with status {response.status}",
                status_code=response.status,
                headers=Headers._from_list(response.headers),
                body=response.take_body(),
            )

    def _websocket_open(
        self,
        url: str | URL,
        headers: HeadersInput,
        subprotocols: Sequence[str],
        config: WebSocketConfig | None,
        timeout: TimeoutArg,
    ) -> WebSocketOpen:
        """Everything the native WebSocket handshake needs, minus the I/O."""
        target = self._ws_target(url)
        hdrs = Headers(self.headers)
        for name in ("accept-encoding", "accept"):
            hdrs.pop(name, None)
        if headers is not None:
            hdrs.update(headers)
        if subprotocols:
            hdrs["Sec-WebSocket-Protocol"] = ", ".join(subprotocols)
        http_url = replace(target, scheme="https" if target.scheme == "wss" else "http")
        req_timeout = None if isinstance(timeout, UseClientDefault) else Timeout.of(timeout)
        req = Request("GET", http_url, hdrs, timeout=req_timeout)
        return self._handshake(self._pool_for(http_url, alone=True), req, target, subprotocols, config)

    def _websocket_forward(
        self, request: _ForwardRequest, subprotocols: Sequence[str], config: WebSocketConfig | None
    ) -> WebSocketOpen:
        """The handshake a server passes on: no headers, cookies or auth of this client."""
        request.fresh_connection = True  # as in Pool.websocket(): for the choice of the pool
        pool = self._pool_now(request)
        url = request.url
        target = replace(url, scheme="wss" if url.scheme == "https" else "ws")
        if subprotocols:
            request.headers["Sec-WebSocket-Protocol"] = ", ".join(subprotocols)
        return self._handshake(pool, request, target, subprotocols, config)

    def _handshake(
        self,
        pool: _core.Pool,
        request: Request,
        target: URL,
        subprotocols: Sequence[str],
        config: WebSocketConfig | None,
    ) -> WebSocketOpen:
        return WebSocketOpen(
            pool=pool,
            target=target,
            url=request.url,
            headers=self._wire_headers(request),
            options=self._options(request, False),
            ws_options=(config or self.config.websocket).to_native(),
            subprotocols=tuple(subprotocols),
            forward=request.forward_body if isinstance(request, _ForwardRequest) else None,
        )

    # ------------------------------------------------------------ lifecycle
    def _check_lifetime_control(self) -> None:
        if self._shared_default:
            raise RuntimeError(
                "The shared default client is owned by wirehawk, which releases its connections at interpreter exit. "
                "Please create your own client if you need to control its lifetime."
            )

    def _detach_pools(self, *, blocking: bool = True) -> list[PoolGroup]:
        # Explicit borrowers only change their own state. In particular, they
        # never wait for another client's TLS setup or the default client lock.
        if self._pool is not _Defaults.pool:
            self._closed = True
            return self._pool._detach() if self._owns_pool else []

        # A finalizer can run inside _for_helpers while it holds this lock.
        if not _Defaults.lock.acquire(blocking=blocking):
            return []
        try:
            if self._closed:
                return []
            self._closed = True
            _Defaults.users.discard(self)
            if _Defaults.users:
                return []
            _Defaults.pool = None
        finally:
            _Defaults.lock.release()
        return self._pool._detach()

    def _abort_sockets(self) -> None:
        for ws in list(self._sockets):  # another thread may take one out meanwhile
            ws._aborted = True
            ws._native.abort()
        self._sockets.clear()

    def _release_at_exit(self) -> None:
        self._abort_sockets()
        # Earlier-registered atexit callbacks run later and may still use either
        # default. Drain connections on the last release without closing the clients.
        with _Defaults.lock:
            _Defaults.users.discard(self)
            if _Defaults.users:
                return
        for group in self._pool._detach(at_exit=True):
            group.close_sync()

    def _close_pools(self) -> None:
        for group in self._detach_pools():
            group.close_sync()

    def __del__(self) -> None:
        # A finalizer may run on any thread, an event loop's included: never
        # block here. Unclosed clients are a bug in the caller, so say so.
        try:
            if self._closed or (self._shared_default and self._pool._released_at_exit):
                return
            self._abort_sockets()
            for group in self._detach_pools(blocking=False):
                group.close_nowait()
            warnings.warn(f"unclosed {type(self).__name__} {self!r}", ResourceWarning, source=self, stacklevel=1)
        except Exception:  # interpreter shutdown, or a half-constructed client
            pass
