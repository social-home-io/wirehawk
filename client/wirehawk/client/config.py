"""Client configuration dataclasses."""

from __future__ import annotations

import base64
import ipaddress
import math
import os
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, fields, replace
from enum import IntEnum, StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote, urlsplit

from wirehawk import _core
from wirehawk._checks import check_duration, check_type
from wirehawk._files import DEFAULT_FILE_CHUNK_SIZE, validate_chunk_size
from wirehawk.http import Headers, HeadersInput
from wirehawk.http.url import _display_url
from wirehawk.json import JSONCodec, default_codec
from wirehawk.tls import StrPath, TLSConfig
from wirehawk.websocket import WebSocketConfig

from .addresses import AddressFilter, Resolver
from .resolver import NativeResolver

if TYPE_CHECKING:
    from _typeshed import DataclassInstance

__all__ = [
    "ClientConfig",
    "HTTPVersion",
    "Limits",
    "ProxyConfig",
    "RedirectConfig",
    "RedirectZones",
    "RetryConfig",
    "TLSContextCache",
    "Timeout",
]


class HTTPVersion(IntEnum):
    """Protocol selection for requests."""

    AUTO = 0  # HTTP/2 when ALPN agrees, HTTP/3 via Alt-Svc when enabled
    HTTP_1_1 = 1
    HTTP_2 = 2
    HTTP_3 = 3


#: The longest timeout sent to the native layer; ``None`` (no timeout) means this too.
NO_TIMEOUT = 365 * 24 * 3600.0


def _repr_with_url(obj: DataclassInstance, url_field: str) -> str:
    """The ``repr()`` a dataclass generates, with the URL in ``url_field`` as :func:`_display_url` shows it.

    Mark that field ``repr=False``: the ``__repr__`` generated for a dataclass
    that inherits it then leaves it out.
    """
    shown = []
    for f in fields(obj):
        if f.name == url_field:
            url = getattr(obj, f.name)
            shown.append(f"{f.name}={None if url is None else _display_url(url)!r}")
        elif f.repr:
            shown.append(f"{f.name}={getattr(obj, f.name)!r}")
    return f"{type(obj).__qualname__}({', '.join(shown)})"


def _phase(seconds: float | None) -> float:
    return NO_TIMEOUT if seconds is None else min(seconds, NO_TIMEOUT)


@dataclass(frozen=True, slots=True)
class Timeout:
    """Timeouts in seconds. ``None`` disables a timeout, and so does 0 for ``read`` and ``write``.

    ``write`` bounds each stall while the request and its body go out
    (:class:`~wirehawk.WriteTimeout`), ``read`` each gap between response
    bytes after that (:class:`~wirehawk.ReadTimeout`); neither bounds the
    whole request. If the server answers before it has taken the whole body,
    the longer one of the two bounds each stall until the body is sent
    (``ReadTimeout``), or none does if one of them is disabled: a server that
    is still reading the body is not timed out for its silence.

    ``total`` (off by default, like aiohttp's ``ClientTimeout(total=)``) is one
    deadline for the whole request: waiting for a connection, connecting,
    connect retries and their backoff, redirects and auth round trips, the
    upload and the response body, also when it is streamed (a ``stream()``
    body that has not fully arrived by the deadline raises when read). It raises
    :class:`~wirehawk.TotalTimeout`. It does not apply to WebSocket handshakes.
    Any timeout longer than a year counts as no timeout.
    ``Timeout.of(seconds)`` leaves it off.
    """

    connect: float | None = 10.0
    read: float | None = 30.0
    write: float | None = 30.0
    pool: float | None = 30.0
    total: float | None = None

    def __post_init__(self) -> None:
        total = self.total
        if total is None:
            return
        if isinstance(total, bool) or not isinstance(total, int | float):
            raise TypeError("Timeout.total must be a number of seconds or None")
        if not math.isfinite(total) or total <= 0:
            raise ValueError("Timeout.total must be a positive, finite number of seconds (or None)")
        object.__setattr__(self, "total", float(total))

    @classmethod
    def of(cls, value: Timeout | float | None) -> Timeout:
        if isinstance(value, Timeout):
            return value
        if value is None:
            return cls(None, None, None, None)
        return cls(float(value), float(value), float(value), float(value))

    def apply(self, o: _core.RequestOptions) -> None:
        # None, and anything longer than a year, is "no timeout": a year.
        o.connect_timeout = _phase(self.connect)
        o.read_timeout = _phase(self.read)
        o.write_timeout = _phase(self.write)
        o.pool_timeout = _phase(self.pool)


@dataclass(frozen=True, slots=True)
class Limits:
    """Connection pool and protocol limits."""

    #: Of the client; 0 = unlimited. A WebSocket counts until its handshake is over, and not while it is open.
    max_connections: int = 100
    max_connections_per_host: int = 0  # 0 = unlimited
    #: Seconds an idle pooled connection is kept; 0 keeps idle connections
    #: until the server closes them (it does *not* turn keep-alive off).
    keepalive_expiry: float = 30.0
    #: ``False``: no keep-alive (aiohttp's ``TCPConnector(force_close=True)``).
    #: Every request gets a new connection, which is closed once its response
    #: ended; HTTP/1.1 requests carry ``Connection: close``, HTTP/2 and HTTP/3
    #: connections carry one request each.
    keepalive: bool = True
    #: Largest body of a buffered (not streamed) response, as received;
    #: larger ones raise PayloadTooLargeError. Use ``stream()`` for bigger
    #: downloads, or 0 for no limit.
    max_response_body: int = 256 * 1024 * 1024
    #: Cap on decompressed response size (buffered and streamed); 0 = unlimited.
    max_decompressed_body: int = 256 * 1024 * 1024
    max_header_size: int = 64 * 1024
    max_headers: int = 256
    h2_initial_window_size: int = 4 * 1024 * 1024
    h2_connection_window_size: int = 16 * 1024 * 1024
    #: Largest HTTP/2 response header list accepted (SETTINGS_MAX_HEADER_LIST_SIZE).
    h2_max_header_list_size: int = 64 * 1024
    h3_initial_max_data: int = 16 * 1024 * 1024
    h3_initial_max_stream_data: int = 4 * 1024 * 1024
    #: QUIC idle timeout of HTTP/3 connections in seconds, a finite number;
    #: 0 = no idle timeout of the client's own (the server's still applies).
    h3_idle_timeout: float = 30.0
    pool_shards: int = 0  # native pools (one per I/O thread); 0 = one per engine thread
    #: WebSockets that may be open at once, from the start of the handshake until the session has ended; 0 =
    #: unlimited. One more raises WebSocketLimitError at once. Of the client, or of all clients of a shared
    #: ConnectionPool. Next to ``max_connections``, which counts a WebSocket during its handshake only.
    max_websockets: int = 0

    def __post_init__(self) -> None:
        check_duration("h3_idle_timeout", self.h3_idle_timeout, allow_zero=True)
        if isinstance(self.max_websockets, bool) or not isinstance(self.max_websockets, int):
            raise TypeError(f"max_websockets must be an int, not {type(self.max_websockets).__name__}")
        if self.max_websockets < 0:
            raise ValueError(f"max_websockets must be >= 0 (0: no limit), got {self.max_websockets}")


class RedirectZones(StrEnum):
    """To which addresses a redirect may lead (:attr:`RedirectConfig.zones`).

    The zones are, from the most public to the least: public addresses,
    private ones (with link-local and all others that aren't public), and
    loopback.
    """

    #: To every address.
    ANY = "any"
    #: To the zone of the server that sent it, or to a more public one.
    NO_MORE_PRIVATE = "no-more-private"


@dataclass(frozen=True, slots=True)
class RedirectConfig:
    follow: bool = True
    max_redirects: int = 20
    #: ``NO_MORE_PRIVATE``: a public server can't redirect the client into the
    #: local network, nor a server there to this machine:
    #: :class:`~wirehawk.AddressBlockedError`. Applies to the redirects that the client
    #: follows. See the address filtering guide.
    zones: RedirectZones = RedirectZones.ANY

    def __post_init__(self) -> None:
        check_type("zones", self.zones, RedirectZones)


@dataclass(frozen=True, slots=True)
class RetryConfig:
    """Retries for connection failures (not for HTTP error statuses).

    ``connect_retries`` retries a :class:`~wirehawk.ConnectError` (refused,
    unreachable, DNS failure), waiting ``backoff_factor`` seconds, doubled
    each time. A :class:`~wirehawk.ConnectTimeout` is not retried: it is a
    :class:`~wirehawk.TimeoutException`, and retrying it would multiply the
    ``Timeout.connect`` deadline the caller chose.
    """

    connect_retries: int = 0
    backoff_factor: float = 0.1


@dataclass(frozen=True, slots=True)
class ProxyConfig:
    """An outbound proxy: ``http://``, ``socks5://`` or ``socks5h://``.

    A URL without a scheme (``proxy.local:3128``) means ``http://``. TLS to the
    proxy itself (``https://``) is not supported and raises ``ValueError``.
    ``repr()`` shows ``url`` without credentials and leaves ``headers`` out.
    """

    url: str = field(repr=False)  # shown by __repr__
    #: Extra headers for the proxy. Only ``Proxy-Authorization`` is supported
    #: (it overrides credentials in ``url``); anything else raises ``ValueError``.
    headers: Mapping[str, str] = field(default_factory=dict, repr=False)

    def __repr__(self) -> str:
        return _repr_with_url(self, "url")

    def __post_init__(self) -> None:
        unsupported = sorted(k for k in self.headers if k.lower() != "proxy-authorization")
        if unsupported:
            raise ValueError(
                f"ProxyConfig.headers only supports Proxy-Authorization; unsupported: {', '.join(unsupported)}"
            )

    @property
    def normalized_url(self) -> str:
        """``url`` with ``http://`` prepended when it has no scheme (``host:port``)."""
        return self.url if "://" in self.url else f"http://{self.url}"

    def to_native(self) -> _core.ProxyOptions:
        p = urlsplit(self.normalized_url)
        scheme = p.scheme.lower()
        if scheme == "https":
            raise ValueError("https:// proxies are not supported; use http:// or socks5://")
        if scheme not in ("http", "socks5", "socks5h"):
            raise ValueError(f"unsupported proxy scheme: {scheme}")
        o = _core.ProxyOptions()
        o.scheme = scheme
        o.host = p.hostname or ""
        o.port = p.port or (1080 if scheme.startswith("socks") else 80)
        user = unquote(p.username or "")
        password = unquote(p.password or "")
        if scheme.startswith("socks"):
            o.username = user
            o.password = password
        elif user:
            token = base64.b64encode(f"{user}:{password}".encode()).decode("ascii")
            o.authorization = f"Basic {token}"
        auth = {k.lower(): v for k, v in self.headers.items()}.get("proxy-authorization")
        if auth:
            o.authorization = auth
        return o

    @classmethod
    def from_environment(cls, scheme: str, host: str, port: int | None = None) -> ProxyConfig | None:
        """``HTTPS_PROXY`` / ``HTTP_PROXY`` / ``ALL_PROXY`` honouring ``NO_PROXY``.

        ``NO_PROXY`` is a comma-separated list of ``*`` (everything), domain
        names (``example.com`` / ``.example.com`` also match subdomains),
        IP addresses and CIDR networks (``10.0.0.0/8``, ``::1``, ``[::1]``),
        each optionally with ``:port`` (then only requests to that port bypass
        the proxy).
        """
        env = {k.lower(): v for k, v in os.environ.items()}
        if "REQUEST_METHOD" in os.environ:
            # CGI (httpoxy): HTTP_PROXY may come from a request's "Proxy:"
            # header, so only the lowercase variable is trusted there.
            env.pop("http_proxy", None)
            if "http_proxy" in os.environ:
                env["http_proxy"] = os.environ["http_proxy"]
        no_proxy = env.get("no_proxy", "")
        if no_proxy == "*":
            return None
        if any(_no_proxy_matches(e, host, port) for e in no_proxy.split(",")):
            return None
        url = env.get(f"{scheme}_proxy") or env.get("all_proxy")
        return cls(url) if url else None


class TLSContextCache:
    """The native client TLS contexts of one :class:`TLSConfig`, each built once.

    Building a context loads the CA store and key material, so a client
    shares its contexts between all of its pools (one per proxy) instead of
    building two or three per pool. Not thread-safe: the client fills and
    clears it while holding its pool lock. A finalizer that the garbage
    collector runs in the thread that holds it may do so in between, though.
    """

    __slots__ = ("_contexts", "tls")

    def __init__(self, tls: TLSConfig) -> None:
        self.tls = tls
        self._contexts: dict[tuple[tuple[str, ...], bool], _core.TlsContext] = {}

    def get(self, alpn: Sequence[str], *, quic: bool = False) -> _core.TlsContext:
        key = (tuple(alpn), quic)
        ctx = self._contexts.get(key)
        if ctx is None:
            built = self.tls.build(server=False, alpn=alpn, quic=quic)
            ctx = self._contexts.setdefault(key, built)
            if ctx is not built:  # a finalizer was first: clear() wouldn't reach this one
                built._stop_keylog()
        return ctx

    def clear(self) -> None:
        """Drop the contexts for good, and end their key logs.

        A context lives on while a native pool, a connection, or an object that
        refers to one (a WebSocket, the traceback of an error) needs it, but
        it logs nothing any more and has closed its ``keylog_file``. A
        handshake that is still running may therefore not be logged.
        """
        empty: dict[tuple[tuple[str, ...], bool], _core.TlsContext] = {}
        contexts, self._contexts = self._contexts, empty
        for context in contexts.values():
            context._stop_keylog()

    def __len__(self) -> int:
        return len(self._contexts)


def _no_proxy_matches(entry: str, host: str, port: int | None) -> bool:
    """Whether one ``NO_PROXY`` entry covers ``host`` (and ``port``, when the entry names one)."""
    entry = entry.strip().lower()
    if not entry:
        return False
    entry_port: int | None = None
    if entry.startswith("["):  # [v6] or [v6]:port
        address, _, rest = entry[1:].partition("]")
        if rest.startswith(":") and rest[1:].isdigit():
            entry_port = int(rest[1:])
        entry = address
    elif entry.count(":") == 1:  # host:port / v4:port (a bare IPv6 address has more colons)
        name, _, digits = entry.partition(":")
        if digits.isdigit():
            entry, entry_port = name, int(digits)
    if entry_port is not None and entry_port != port:
        return False
    host = host.lower().strip("[]")
    try:
        network = ipaddress.ip_network(entry, strict=False)
    except ValueError:
        name = entry.removeprefix("*").lstrip(".")
        return bool(name) and (host == name or host.endswith("." + name))
    try:
        return ipaddress.ip_address(host) in network
    except ValueError:
        return False  # a host name never matches an IP entry (no DNS lookups here)


def _check_unix_path(value: object) -> str:
    """``ClientConfig.unix_path`` as the ``str`` the native connect takes; raises for what could never connect."""
    if isinstance(value, bool) or not isinstance(value, str | os.PathLike):
        raise TypeError(f"unix_path must be a str or a path object, not {type(value).__name__}")
    path = os.fspath(value)
    if not isinstance(path, str):
        raise TypeError(f"unix_path must be a str or a path object, not one that gives {type(path).__name__}")
    limit = _core.UNIX_PATH_MAX
    if path.startswith("\0"):
        # Linux: a name in the abstract namespace, with no file. All of its
        # bytes count, so no NUL ends it and one more byte fits.
        if not sys.platform.startswith("linux"):
            raise ValueError("unix_path: abstract socket names (a leading NUL) exist on Linux only")
        if len(path) == 1 or "\0" in path[1:]:
            raise ValueError(f"unix_path must be an absolute path or an abstract name without NUL bytes: {path!r}")
        limit += 1
    elif not os.path.isabs(path) or "\0" in path:
        raise ValueError(f"unix_path must be an absolute path: {path!r}")
    try:
        size = len(path.encode())  # the bytes the native connect gets
    except UnicodeEncodeError:
        raise ValueError(f"unix_path must be valid Unicode (no lone surrogates): {path!r}") from None
    if size > limit:
        raise ValueError(f"unix_path is longer than {limit} bytes, the most a socket address holds: {path!r}")
    return path


#: The sections of a :class:`ClientConfig`: anything else would only fail in use.
_SECTIONS: dict[str, type] = {
    "timeout": Timeout,
    "limits": Limits,
    "tls": TLSConfig,
    "redirects": RedirectConfig,
    "retries": RetryConfig,
    "websocket": WebSocketConfig,
    "json": JSONCodec,
}


@dataclass(frozen=True, slots=True, kw_only=True)
class ClientConfig:
    """Everything a :class:`~wirehawk.client.SyncClient` needs.

    All fields have production-ready defaults; pass a ``ClientConfig`` or the
    same names as keyword arguments to the client constructor. ``repr()``
    shows ``base_url`` without credentials, query and fragment and leaves
    ``headers`` out.
    """

    base_url: str | None = field(default=None, repr=False)  # shown by __repr__
    headers: HeadersInput = field(default=None, repr=False)
    timeout: Timeout = field(default_factory=Timeout)
    limits: Limits = field(default_factory=Limits)
    tls: TLSConfig = field(default_factory=TLSConfig)
    http_version: HTTPVersion = HTTPVersion.AUTO
    http1: bool = True
    http2: bool = True
    http3: bool = False
    redirects: RedirectConfig = field(default_factory=RedirectConfig)
    retries: RetryConfig = field(default_factory=RetryConfig)
    proxy: ProxyConfig | None = None
    trust_env: bool = True
    #: The Unix domain socket that every connection of this client goes to
    #: (aiohttp's ``UnixConnector(path=)``, httpx's ``uds=``): requests,
    #: WebSockets and what a ``ProxyResponse`` passes on. An absolute path, as
    #: a ``str`` or a path object; kept as a ``str``. On Linux a name that
    #: starts with ``"\0"`` is an abstract socket. URLs stay ``http://`` or
    #: ``https://`` and give the ``Host`` header, the path, cookies, and for
    #: ``https://`` the name the certificate is verified for; nothing is
    #: resolved and nothing leaves the machine. ``None``: TCP (and QUIC).
    #:
    #: What needs an IP address contradicts it and raises ``ValueError``:
    #: ``proxy``, ``address_filter``, ``resolver``, ``local_address`` and
    #: HTTP/3. Proxies of the environment (``trust_env``) are not used. A
    #: redirect to another origin raises ``InvalidRequestError`` instead of
    #: being sent to the socket under the other name.
    unix_path: StrPath | None = None
    decompress: bool = True
    #: Keep a :class:`~wirehawk.client.CookieJar`: store ``Set-Cookie`` from
    #: responses and send matching cookies. ``False``: neither (cookies passed
    #: per request with ``cookies=`` are still sent).
    cookie_jar: bool = True
    user_agent: str | None = "wirehawk"
    websocket: WebSocketConfig = field(default_factory=WebSocketConfig)
    json: JSONCodec = default_codec
    local_address: str | None = None
    happy_eyeballs_delay: float = 0.25
    io_threads: int | None = None  # None: share the process-wide engine
    #: SSRF guard: ``address_filter(host, address, port)`` is called for every
    #: address a request's host resolves to (an IP-literal host included),
    #: on the calling thread, before anything is connected; only addresses it
    #: returns ``True`` for are dialled, and the connection is pinned to them
    #: (no second DNS lookup). Applies to every redirect hop, retry,
    #: WebSocket and HTTP/3 connect. None allowed: :class:`~wirehawk.AddressBlockedError`.
    #: An ``async def`` one is only accepted by :class:`~wirehawk.client.AsyncClient`
    #: (``SyncClient`` raises ``TypeError``). The connect timeout includes and ends it.
    #: See :func:`~wirehawk.client.public_address_only` and the address filtering guide.
    address_filter: AddressFilter | None = None
    #: ``resolver(host, port) -> addresses``: replaces the (cached) system
    #: resolver and pins requests to its answer (then filtered by
    #: ``address_filter``); called on every request. A plain function is
    #: called directly by both clients (blocking the event loop under
    #: :class:`~wirehawk.client.AsyncClient`) and is not interrupted by the
    #: connect timeout (an overrun raises ``ConnectTimeout`` once it
    #: returns); a coroutine function is only accepted by ``AsyncClient``
    #: (``SyncClient`` raises ``TypeError``), which cancels it at the timeout.
    #: Lookup time is taken off the connect timeout.
    #: TLS and the ``Host`` header still use the host name.
    #: An :class:`~wirehawk.client.NativeResolver` instead switches every
    #: lookup of the client to the native c-ares resolver (no lookup
    #: threads, cancellable; see its docs): alone it does not pin requests,
    #: with ``address_filter`` its answers are vetted and pinned as above.
    resolver: Resolver | NativeResolver | None = None
    #: Seconds this client reuses a system-resolver (or ``NativeResolver``)
    #: answer for a host name in the lookups it makes itself to vet and pin
    #: requests (with ``address_filter``; a custom ``resolver`` is not
    #: cached, nor are the lookups of an unpinned connect). ``None`` or ``0``:
    #: no caching. Per client: see ``clear_dns_cache()``. ``address_filter``
    #: still runs on every request, cached answer or not.
    dns_cache_ttl: float | None = 10.0

    #: Maximum bytes read per file upload chunk.
    file_chunk_size: int = DEFAULT_FILE_CHUNK_SIZE

    def __post_init__(self) -> None:
        for name, expected in _SECTIONS.items():
            check_type(name, getattr(self, name), expected)
        if self.proxy is not None:
            check_type("proxy", self.proxy, ProxyConfig)
        validate_chunk_size(self.file_chunk_size, "file_chunk_size")
        ttl = self.dns_cache_ttl
        if ttl is not None and (
            isinstance(ttl, bool) or not isinstance(ttl, (int, float)) or not math.isfinite(ttl) or ttl < 0
        ):
            raise ValueError(f"dns_cache_ttl must be None or a finite number >= 0, not {ttl!r}")
        if self.unix_path is not None:
            object.__setattr__(self, "unix_path", _check_unix_path(self.unix_path))
            # Each of these needs an IP address to act on. Ignoring one would
            # leave its user with less than they asked for (an SSRF guard that
            # vets nothing, a proxy that is bypassed), so none is accepted.
            contradicts = {
                "proxy": self.proxy is not None,
                "address_filter": self.address_filter is not None,
                "resolver": self.resolver is not None,
                "local_address": bool(self.local_address),
                "http3": self.http3,
                "HTTP/3 (http_version)": self.http_version == HTTPVersion.HTTP_3,
            }
            for name, given in contradicts.items():
                if given:
                    raise ValueError(
                        f"unix_path cannot be combined with {name}: every connection goes to the Unix domain "
                        f"socket; remove one of the two (use a separate client for requests over TCP)"
                    )

    def __repr__(self) -> str:
        return _repr_with_url(self, "base_url")

    def default_headers(self) -> Headers:
        h = Headers(self.headers)
        if self.user_agent and "user-agent" not in h:
            h["User-Agent"] = self.user_agent
        if "accept" not in h:
            h["Accept"] = "*/*"
        if self.decompress and "accept-encoding" not in h:
            h["Accept-Encoding"] = "gzip, deflate, br, zstd"
        return h

    def pool_options(self, proxy: ProxyConfig | None, contexts: TLSContextCache | None = None) -> _core.PoolOptions:
        """Native pool options; TLS contexts come from ``contexts`` (built on demand) when given."""
        if contexts is None or contexts.tls is not self.tls:
            contexts = TLSContextCache(self.tls)
        o = _core.PoolOptions()
        alpn: list[str] = []
        if self.http2:
            alpn.append("h2")
        if self.http1:
            alpn.append("http/1.1")
        o.tls = contexts.get(alpn or ["http/1.1"])
        o.tls_h1 = contexts.get(["http/1.1"])  # the same context when HTTP/2 is off
        if self.http3 or self.http_version is HTTPVersion.HTTP_3:
            o.quic_tls = contexts.get(["h3"], quic=True)
            o.http3 = self.http3
        o.http1 = self.http1
        o.http2 = self.http2
        o.max_connections = self.limits.max_connections
        o.max_connections_per_host = self.limits.max_connections_per_host
        o.keepalive_expiry = self.limits.keepalive_expiry
        o.force_close = not self.limits.keepalive
        o.happy_eyeballs_delay = self.happy_eyeballs_delay
        o.local_address = self.local_address or ""
        o.unix_path = "" if self.unix_path is None else os.fspath(self.unix_path)  # a str since __post_init__
        if isinstance(self.resolver, NativeResolver):
            o.dns = self.resolver.to_native()
        if proxy is not None:
            o.proxy = proxy.to_native()
        lim = _core.ClientConnLimits()
        lim.max_header_size = self.limits.max_header_size
        lim.max_headers = self.limits.max_headers
        lim.h2_initial_window_size = self.limits.h2_initial_window_size
        lim.h2_connection_window_size = self.limits.h2_connection_window_size
        lim.h2_max_header_list_size = self.limits.h2_max_header_list_size
        lim.h3_initial_max_data = self.limits.h3_initial_max_data
        lim.h3_initial_max_stream_data = self.limits.h3_initial_max_stream_data
        lim.h3_idle_timeout = self.limits.h3_idle_timeout
        o.limits = lim
        return o


_CONFIG_FIELDS = frozenset(f.name for f in fields(ClientConfig))


def _changed[T: (TLSConfig, RedirectConfig)](name: str, given: Mapping[str, Any], default: T, **changes: Any) -> T:
    """The section ``name`` of ``given``, or ``default``, with what a short form changes."""
    section: T = given.get(name, default)
    check_type(name, section, _SECTIONS[name])  # before replace(), whose error names neither
    return replace(section, **changes)


def resolve_config(config: ClientConfig | None, overrides: Mapping[str, Any]) -> ClientConfig:
    """Merge keyword overrides (incl. requests-style shortcuts) into a config."""
    cfg = config or ClientConfig()
    if not overrides:
        return cfg
    direct: dict[str, Any] = {}
    # What the short forms change is applied last: they win over the section, whichever was given first.
    tls_changes: dict[str, Any] = {}
    redirect_changes: dict[str, Any] = {}
    for key, value in overrides.items():
        if key == "verify":
            if isinstance(value, bool):
                tls_changes["verify"] = value
                continue
            path = os.fspath(value) if isinstance(value, str | os.PathLike) else None
            if not isinstance(path, str):
                raise TypeError(
                    "verify must be True, False or the path of a CA file (str or os.PathLike[str]), "
                    f"not {type(value).__name__}"
                )
            if not path:  # TLSConfig takes it for "unset": the system store would replace an inherited CA
                raise ValueError("verify must not be an empty path; use True to verify without a CA file of your own")
            # Only a plain Path is kept as given: any other object could give another path, or none, later.
            tls_changes["ca_file"] = value if type(value) is type(Path()) else path
            tls_changes["verify"] = True  # a CA is there to be checked: the base may have turned it off
        elif key == "cert":
            if isinstance(value, tuple):
                tls_changes["cert_file"] = value[0]
                tls_changes["key_file"] = value[1] if len(value) > 1 else None
                if len(value) > 2:
                    tls_changes["key_password"] = value[2]
            else:
                tls_changes["cert_file"] = value
        elif key == "timeout":
            direct["timeout"] = Timeout.of(value)
        elif key == "proxy":
            direct["proxy"] = ProxyConfig(value) if isinstance(value, str) else value
        elif key == "follow_redirects":
            redirect_changes["follow"] = bool(value)
        elif key == "max_redirects":
            redirect_changes["max_redirects"] = int(value)
        elif key in _CONFIG_FIELDS:
            direct[key] = value
        else:
            raise TypeError(f"unexpected client option: {key!r}")
    if tls_changes:
        direct["tls"] = _changed("tls", direct, cfg.tls, **tls_changes)
    if redirect_changes:
        direct["redirects"] = _changed("redirects", direct, cfg.redirects, **redirect_changes)
    return replace(cfg, **direct)
