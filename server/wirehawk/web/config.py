"""Server configuration.

Every knob is a frozen dataclass; :class:`ServerConfig` composes them and
translates to the native structs with :meth:`ServerConfig.to_native`.

>>> ServerConfig(
...     listen=[ListenConfig(port=8443, tls=TLSConfig(cert_file="c.pem", key_file="k.pem"), http3=True)],
...     limits=ServerLimits(max_body_size=16 * 1024 * 1024),
...     execution=ExecutionConfig(mode=ExecutionMode.THREADED),
... )

Naming: the per-section dataclasses end in ``Config``; the two value-like
groups that also exist on the client are prefixed instead (``ServerLimits``,
``ServerTimeouts`` vs. the client's ``Limits`` and ``Timeout``) so that both
can be imported side by side, matching the native ``ServerLimits`` /
``ServerTimeouts`` structs.
"""

from __future__ import annotations

import asyncio
import logging
import os
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import Enum, StrEnum
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network

from wirehawk import _core
from wirehawk._checks import check_duration, check_server_tls, check_type
from wirehawk._files import DEFAULT_FILE_CHUNK_SIZE, validate_chunk_size
from wirehawk._origin import canonical_origin, shown
from wirehawk._runtime.cpus import usable_cpus
from wirehawk.http import URL
from wirehawk.json import JSONCodec, default_codec
from wirehawk.tls import TLSConfig
from wirehawk.websocket import WebSocketConfig

from ._fields import is_async_callable, is_token, valid_field_value
from ._forwarded import pack_networks, parse_origin
from .access_log import AccessLogFormatter

__all__ = [
    "AccessLogConfig",
    "ClientDisconnect",
    "CompressionConfig",
    "ExecutionConfig",
    "ExecutionMode",
    "FrameOptions",
    "HSTSConfig",
    "HTTP1Config",
    "HTTP2Config",
    "HTTP3Config",
    "HardenedServerConfig",
    "HostGroup",
    "ListenConfig",
    "ListenerTLS",
    "ReferrerPolicy",
    "SecurityHeadersConfig",
    "SecurityPolicy",
    "ServerConfig",
    "ServerLimits",
    "ServerTimeouts",
    "WorkersConfig",
]


_QUIC_VARINT_MAX = 2**62 - 1

#: Fields the native error responses set themselves, that frame the message
#: or that describe a body they do not have.
_ERROR_HEADERS_RESERVED = frozenset(
    {
        "content-length",
        "content-type",
        "content-encoding",
        "content-range",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "proxy-connection",
        "upgrade",
        "te",
        "trailer",
    }
)
_ERROR_HEADERS_MAX_FIELDS = 64
_ERROR_HEADERS_MAX_NAME = 256
#: Bytes on the wire: "name: value\r\n" per field (HTTP/2 and HTTP/3 count 32 per field more).
_ERROR_HEADERS_MAX = 8 * 1024


def _static_headers(option: str, value: Mapping[str, str] | Sequence[tuple[str, str]]) -> tuple[tuple[str, str], ...]:
    """The headers of a setting, checked: they go out on native errors as they are."""
    items = tuple(value.items()) if isinstance(value, Mapping) else tuple(value)
    if len(items) > _ERROR_HEADERS_MAX_FIELDS:
        raise ValueError(f"{option}: {len(items)} fields, at most {_ERROR_HEADERS_MAX_FIELDS}")
    size = 0
    for item in items:
        if not isinstance(item, tuple) or len(item) != 2:
            raise TypeError(f"{option}: expected (name, value) pairs, got {item!r}")
        name, val = item
        if not is_token(name) or len(name) > _ERROR_HEADERS_MAX_NAME:
            raise ValueError(f"{option}: invalid header name {name!r} (a token, at most 256 characters)")
        if name.lower() in _ERROR_HEADERS_RESERVED:
            raise ValueError(f"{option}: {name!r} is set by the server itself")
        if not valid_field_value(val, ascii_only=True):
            raise ValueError(
                f"{option}: invalid value for {name!r} "
                "(visible ASCII, spaces only between characters, no control characters)"
            )
        size += len(name) + len(val) + 4
    if size > _ERROR_HEADERS_MAX:
        raise ValueError(f"{option}: {size} bytes, at most {_ERROR_HEADERS_MAX}")
    return items


def _positive(name: str, value: float, *, allow_zero: bool = False) -> None:
    if value < 0 or (value == 0 and not allow_zero):
        raise ValueError(f"{name} must be {'>= 0' if allow_zero else '> 0'}, got {value!r}")


def ip_version(host: str) -> int | None:
    """4 or 6 for an IP address, None for a name."""
    try:
        return ip_address(host).version
    except ValueError:
        return None


def _network(name: str, value: str | IPv4Network | IPv6Network) -> IPv4Network | IPv6Network:
    if not isinstance(value, (str, IPv4Network, IPv6Network)):  # ip_network() also takes numbers and bytes
        raise TypeError(f"{name}: expected a network such as '10.0.0.0/8', got {value!r}")
    try:
        network = ip_network(value)
    except ValueError as exc:
        raise ValueError(f"{name}: {exc}") from None
    if isinstance(network, IPv6Network):
        if network.network_address.scope_id is not None:
            raise ValueError(f"{name}: a network has no zone: {value}")
        mapped = network.network_address.ipv4_mapped
        if mapped is not None and network.prefixlen >= 96:  # the server sees these peers as IPv4
            return IPv4Network((mapped, network.prefixlen - 96))
    return network


def networks(name: str, values: Sequence[str | IPv4Network | IPv6Network]) -> tuple[IPv4Network | IPv6Network, ...]:
    """The networks of the option ``name``, IPv4-mapped ones as IPv4."""
    if isinstance(values, str):
        raise TypeError(f"{name} must be a sequence of networks, not a string")
    return tuple(_network(name, value) for value in values)


class HostGroup(Enum):
    """Hosts that :attr:`ServerConfig.allowed_hosts` can have without naming each. No strings: those are hosts."""

    #: Every IPv4 and IPv6 address, as browsers write it, without a zone. A site can't get its pages under
    #: the address of your server with DNS rebinding, since that takes a name.
    IP_ADDRESSES = "ip_addresses"


def _allowed_hosts(values: Collection[str | HostGroup]) -> tuple[str | HostGroup, ...]:
    if isinstance(values, (str, bytes)) or not isinstance(values, Collection):
        raise TypeError(
            f"allowed_hosts must be a collection of strings and HostGroup members or None, not {type(values).__name__}"
        )
    if not values:
        raise ValueError("allowed_hosts is empty, so the server would refuse every request: list a host, or pass None")
    return tuple(dict.fromkeys(v if isinstance(v, HostGroup) else _allowed_host(v) for v in values))


def native_hosts(allowed: Collection[str | HostGroup] | None) -> list[str]:
    """What the core takes for checked ``allowed_hosts``. ``"[*]"``, which no host is, stands for every IP address."""
    return ["[*]" if isinstance(host, HostGroup) else host for host in allowed or ()]


def _allowed_host(value: str) -> str:
    """The host as browsers write it and the core compares it: lower case, IDNA, IPv6 in brackets, no final dot."""
    if not isinstance(value, str):
        raise TypeError(f"allowed_hosts: expected a string or a HostGroup member, got {type(value).__name__}")
    host = value.removeprefix("*.")
    below = host != value
    host = host.removesuffix(".")
    bracketed = host.startswith("[") and host.endswith("]")
    try:
        # Without the zone, which may be empty: ip_address() refuses that.
        address = ip_address((host[1:-1] if bracketed else host).partition("%")[0])
    except ValueError:
        if ":" in host:
            raise ValueError(
                f"allowed_hosts: {shown(value)} is no host: leave out scheme and port, every port is allowed"
            ) from None
    else:
        if below:
            raise ValueError(f"allowed_hosts: {shown(value)}: an IP address has no names below it")
        if "%" in host:
            raise ValueError(f"allowed_hosts: {shown(value)}: leave out the zone, browsers don't send it")
        if address.version == 6:
            host = f"[{address}]"
    try:
        if host.endswith("."):
            raise ValueError("two final dots")
        host = canonical_origin(f"http://{host}").removeprefix("http://")
        for label in host.split("."):
            if label.startswith("xn--") and label[4:].encode().decode("punycode").isascii():
                raise ValueError("no international name")
    except ValueError:  # its text would show the URL made here
        raise ValueError(
            f"allowed_hosts: {shown(value)} is not a host such as 'app.example' or '*.app.example': "
            "write it as the address bar of a browser shows it"
        ) from None
    if len(host) > (251 if below else 253):
        raise ValueError("allowed_hosts: a host name has at most 253 characters, with a label in place of '*'")
    if host[0] != "[" and max(map(len, host.split("."))) > 63:
        raise ValueError(f"allowed_hosts: {shown(value)}: a part between two dots has at most 63 characters")
    return f"*.{host}" if below else host


@dataclass(frozen=True, slots=True, kw_only=True)
class ListenConfig:
    """One host and port to listen on. TLS enables HTTPS (h2 via ALPN); ``http3`` adds a QUIC listener on the port."""

    #: An IP address, or a name: every address it resolves to. ``"0.0.0.0"``
    #: is all IPv4 interfaces, ``""`` all of IPv6 and IPv4. So is ``"::"``, but
    #: there an IPv4 client has an address like ``::ffff:192.0.2.1``.
    host: str = "127.0.0.1"
    port: int = 8080
    #: No IPv4: ``"::"`` and ``""`` take IPv6 connections only, and a name
    #: stands for its IPv6 addresses.
    ipv6_only: bool = False
    tls: TLSConfig | None = None
    http3: bool = False
    reuse_port: bool = False
    backlog: int = 1024

    def __post_init__(self) -> None:
        if not 0 <= self.port <= 65535:
            raise ValueError(f"port out of range: {self.port}")
        if self.ipv6_only and ip_version(self.host) == 4:
            raise ValueError(f"ipv6_only: {self.host} is an IPv4 address")
        if self.http3 and self.tls is None:
            raise ValueError("HTTP/3 requires TLS (set ListenConfig.tls)")
        if self.tls is not None and not self.tls.has_identity:
            raise ValueError("server TLS needs a certificate (cert_file/key_file or pkcs12)")
        if self.tls is not None:
            check_server_tls(self.tls)

    @property
    def scheme(self) -> str:
        return "https" if self.tls else "http"


@dataclass(frozen=True, slots=True, kw_only=True)
class ServerLimits:
    """Request size and connection limits (protect against abuse)."""

    max_request_line: int = 8 * 1024
    max_header_size: int = 16 * 1024
    max_headers: int = 128
    max_body_size: int = 64 * 1024 * 1024  # 0 = unlimited
    inline_body_limit: int = 256 * 1024  # bodies up to this size arrive with the request
    body_high_water: int = 1024 * 1024  # streamed-body backpressure threshold
    #: Open connections (incl. TLS/QUIC handshakes in progress) per server
    #: process; more are refused until some close. 0 = unlimited. The limit of
    #: open files of the process applies as well, and is often lower (1024):
    #: at that one, new connections wait instead.
    max_connections: int = 10_000
    #: Open connections (counted as above) per client: one IPv4 address, or
    #: one IPv6 network of ``client_ipv6_prefix`` bits. More are refused
    #: before the TLS handshake. 0 = off.
    max_connections_per_client: int = 0
    #: Running requests per client, over all its connections and HTTP/2 and
    #: HTTP/3 streams. Behind ``ServerConfig.trusted_proxies`` the client is
    #: ``request.client_ip``. More get a 429 with ``Retry-After``. A request
    #: runs until its handler ends and the response is handed over, a
    #: WebSocket until its handler ends.
    #: 0 = off.
    max_requests_per_client: int = 0
    #: Open WebSockets per server process, over all connections and versions
    #: of HTTP, with those whose handshake is not decided yet. More handshakes
    #: get a 503 with ``Retry-After`` before middlewares, login and handler.
    #: ``Server.websocket_count`` tells how many are open. 0 = off.
    max_websockets: int = 0
    client_ipv6_prefix: int = 64
    #: Networks and addresses without a per-client limit. The
    #: ``ServerConfig.trusted_proxies`` have none either.
    exempt_clients: Sequence[str | IPv4Network | IPv6Network] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.max_websockets, int) or isinstance(self.max_websockets, bool):
            raise TypeError(f"max_websockets must be an int, not {type(self.max_websockets).__name__}")
        for name in ("max_request_line", "max_header_size", "max_headers", "body_high_water"):
            _positive(name, getattr(self, name))
        for name in (
            "max_body_size",
            "inline_body_limit",
            "max_connections",
            "max_connections_per_client",
            "max_requests_per_client",
            "max_websockets",
        ):
            _positive(name, getattr(self, name), allow_zero=True)
        if not 1 <= self.client_ipv6_prefix <= 128:
            raise ValueError(f"client_ipv6_prefix must be in [1, 128], got {self.client_ipv6_prefix!r}")
        object.__setattr__(self, "exempt_clients", networks("exempt_clients", self.exempt_clients))

    def to_native(self) -> _core.ServerLimits:
        n = _core.ServerLimits()
        n.max_request_line = self.max_request_line
        n.max_header_size = self.max_header_size
        n.max_headers = self.max_headers
        n.max_body_size = self.max_body_size
        n.inline_body_limit = self.inline_body_limit
        n.body_high_water = self.body_high_water
        n.max_connections = self.max_connections
        n.max_connections_per_client = self.max_connections_per_client
        n.max_websockets = self.max_websockets
        n.client_ipv6_prefix = self.client_ipv6_prefix
        n.exempt_clients = [str(network) for network in self.exempt_clients]
        return n


@dataclass(frozen=True, slots=True, kw_only=True)
class ServerTimeouts:
    """Connection timeouts in seconds, all finite and (except ``shutdown_grace``) above 0."""

    keepalive: float = 75.0
    request_header: float = 30.0
    #: A body read waits this long for the client; also per route (``body_read_timeout``)
    #: and request (``Request.set_body_read_timeout()``).
    body_read: float = 60.0
    #: A request body takes at most this long to arrive, however steadily it does; ``None``: no limit.
    #: Also per route (``body_total_timeout``) and request (``Request.set_body_total_timeout()``).
    body_total: float | None = None
    #: The client may take none of a response for this long; also per route
    #: (``write_timeout``) and response (``StreamResponse.write_timeout``).
    write: float = 60.0
    tls_handshake: float = 10.0
    shutdown_grace: float = 10.0  # time in-flight requests get on shutdown

    def __post_init__(self) -> None:
        for name in ("keepalive", "request_header", "body_read", "write", "tls_handshake"):
            check_duration(name, getattr(self, name))
        if self.body_total is not None:
            check_duration("body_total", self.body_total)
        check_duration("shutdown_grace", self.shutdown_grace, allow_zero=True)

    def to_native(self) -> _core.ServerTimeouts:
        n = _core.ServerTimeouts()
        n.keepalive = self.keepalive
        n.request_header = self.request_header
        n.body_read = self.body_read
        n.body_total = self.body_total or 0
        n.write = self.write
        n.tls_handshake = self.tls_handshake
        return n


@dataclass(frozen=True, slots=True, kw_only=True)
class HTTP1Config:
    """HTTP/1.x settings."""

    enabled: bool = True
    keepalive: bool = True
    #: Pipelined requests answered while earlier responses still wait for the
    #: client to read them. Fewer if those are large: with a file or more than
    #: 64 KiB waiting, the next request waits, too.
    max_pipelined: int = 16

    def __post_init__(self) -> None:
        _positive("max_pipelined", self.max_pipelined)

    def to_native(self) -> _core.Http1Settings:
        n = _core.Http1Settings()
        n.enabled = self.enabled
        n.keepalive = self.keepalive
        n.max_pipelined = self.max_pipelined
        return n


@dataclass(frozen=True, slots=True, kw_only=True)
class HTTP2Config:
    """HTTP/2 settings (RFC 9113)."""

    enabled: bool = True
    cleartext: bool = True  # h2c (prior knowledge) on plaintext listeners
    max_concurrent_streams: int = 128
    initial_window_size: int = 1024 * 1024
    # Also bounds the streamed request-body bytes buffered per connection:
    # connection credit is only returned as handlers consume the bodies.
    connection_window_size: int = 16 * 1024 * 1024
    max_frame_size: int = 16 * 1024
    max_header_list_size: int = 64 * 1024
    enable_connect_protocol: bool = True  # RFC 8441 WebSockets over HTTP/2
    max_rst_per_second: int = 100  # rapid-reset (CVE-2023-44487) mitigation

    def __post_init__(self) -> None:
        if not 16384 <= self.max_frame_size <= 16777215:
            raise ValueError("max_frame_size must be in [16384, 16777215]")
        if self.initial_window_size > 2**31 - 1 or self.connection_window_size > 2**31 - 1:
            raise ValueError("HTTP/2 window sizes must be < 2**31")

    def to_native(self) -> _core.Http2Settings:
        n = _core.Http2Settings()
        n.enabled = self.enabled
        n.cleartext = self.cleartext
        n.max_concurrent_streams = self.max_concurrent_streams
        n.initial_window_size = self.initial_window_size
        n.connection_window_size = self.connection_window_size
        n.max_frame_size = self.max_frame_size
        n.max_header_list_size = self.max_header_list_size
        n.enable_connect_protocol = self.enable_connect_protocol
        n.max_rst_per_second = self.max_rst_per_second
        return n


@dataclass(frozen=True, slots=True, kw_only=True)
class HTTP3Config:
    """QUIC/HTTP/3 settings (used by listeners with ``http3=True``)."""

    max_streams_bidi: int = 100
    idle_timeout: float = 30.0  # QUIC transport idle timeout; idle connections close after timeouts.keepalive
    initial_max_data: int = 16 * 1024 * 1024  # bounds buffered request-body bytes per connection
    initial_max_stream_data: int = 1024 * 1024
    alt_svc_max_age: int = 86400
    #: The UDP port that ``Alt-Svc`` tells clients to use, if a container or
    #: firewall publishes another one than the listener's. ``None``: that of the
    #: first HTTP/3 listener. One port for the whole server.
    alt_svc_port: int | None = None
    enable_connect_protocol: bool = True  # RFC 9220 WebSockets over HTTP/3

    def __post_init__(self) -> None:
        for name in ("max_streams_bidi", "initial_max_data", "initial_max_stream_data"):
            _positive(name, getattr(self, name))
        check_duration("idle_timeout", self.idle_timeout)
        _positive("alt_svc_max_age", self.alt_svc_max_age, allow_zero=True)
        for name in ("max_streams_bidi", "initial_max_data", "initial_max_stream_data"):
            if getattr(self, name) > _QUIC_VARINT_MAX:
                raise ValueError(f"{name} must be < 2**62")
        if self.alt_svc_max_age > 2**32 - 1:
            raise ValueError("alt_svc_max_age must be < 2**32")
        if self.alt_svc_port is not None and not 1 <= self.alt_svc_port <= 65535:
            raise ValueError(f"alt_svc_port out of range: {self.alt_svc_port}")

    def to_native(self, enabled: bool) -> _core.Http3Settings:
        n = _core.Http3Settings()
        n.enabled = enabled
        n.max_streams_bidi = self.max_streams_bidi
        n.idle_timeout = self.idle_timeout
        n.initial_max_data = self.initial_max_data
        n.initial_max_stream_data = self.initial_max_stream_data
        n.alt_svc_max_age = self.alt_svc_max_age
        n.alt_svc_port = self.alt_svc_port or 0
        n.enable_connect_protocol = self.enable_connect_protocol
        return n


class ExecutionMode(StrEnum):
    """How handlers run.

    * ``AUTO``: asyncio loop; ``async def`` handlers run on the loop, plain
      ``def`` handlers in a thread pool. Supports everything.
    * ``THREADED``: no event loop; native worker threads call plain ``def``
      handlers directly (lowest overhead for blocking code). ``async def``
      handlers are rejected at startup.
    """

    AUTO = "auto"
    THREADED = "threaded"


class ClientDisconnect(StrEnum):
    """What becomes of a handler whose client went away (``ServerConfig.client_disconnect``).

    * ``CONTINUE``: it runs to its end, and its response is discarded.
    * ``CANCEL``: the task of an ``async def`` handler is cancelled, with its
      middlewares (aiohttp's ``handler_cancellation=True``). A ``def`` handler
      can't be interrupted and runs on, but one that still waits for a thread
      doesn't start. Both hold in either :class:`ExecutionMode`.

    Under both, :attr:`Request.disconnected` tells a handler of either form.
    With ``CANCEL`` every request is watched from the start; otherwise only
    those that read the property.
    """

    CONTINUE = "continue"
    CANCEL = "cancel"


class IoThreadScaling(StrEnum):
    """How many of the ``ExecutionConfig.io_threads`` serve connections.

    * ``ADAPTIVE``: two at first, one more whenever they are busy and Python
      still keeps up, and fewer again when the load falls. All of them are
      started; those that are not needed sleep. Never more than the process
      has CPUs, divided by ``WorkersConfig.processes``; one at first if that
      leaves two or fewer. Linux only: elsewhere the same as ``FIXED``.
    * ``FIXED``: all of them, always.
    """

    ADAPTIVE = "adaptive"
    FIXED = "fixed"


@dataclass(frozen=True, slots=True, kw_only=True)
class ExecutionConfig:
    mode: ExecutionMode = ExecutionMode.AUTO
    #: Native I/O threads, at most (see ``io_scaling``); 0: ``min(4, cpus)``, with the CPUs that the process
    #: may use.
    io_threads: int = 0
    #: How many of them serve connections: as many as the load asks for, or all.
    io_scaling: IoThreadScaling = IoThreadScaling.ADAPTIVE
    #: Threads for ``def`` handlers; 0: ``min(32, cpus + 4)``. In ``AUTO`` mode as many native ones find
    #: static files, and read the small ones.
    handler_threads: int = 0
    file_threads: int = 4  # native threads reading and sending all other files, started on demand
    loop_factory: Callable[[], asyncio.AbstractEventLoop] | None = None  # e.g. uvloop.new_event_loop

    def __post_init__(self) -> None:
        if not isinstance(self.mode, ExecutionMode):  # a string would compare equal, but not be the member
            raise TypeError(
                "mode must be an ExecutionMode (ExecutionMode.AUTO or ExecutionMode.THREADED), "
                f"not {type(self.mode).__name__}"
            )
        if not isinstance(self.io_scaling, IoThreadScaling):
            raise TypeError(
                "io_scaling must be an IoThreadScaling (IoThreadScaling.ADAPTIVE or IoThreadScaling.FIXED), "
                f"not {type(self.io_scaling).__name__}"
            )
        if not 0 <= self.io_threads <= 1024:
            raise ValueError("io_threads must be in [0, 1024]")
        if not 0 <= self.handler_threads <= 1024:
            raise ValueError("handler_threads must be in [0, 1024]")
        if not 1 <= self.file_threads <= 1024:
            raise ValueError("file_threads must be in [1, 1024]")

    @property
    def resolved_io_threads(self) -> int:
        return self.io_threads or min(4, usable_cpus())

    def _io_scale(self, processes: int, least: int = 2) -> tuple[int, int] | None:
        """The fewest and the most threads that serve connections; None: all, always.

        ``least``: as many at first, if there are CPUs for more.
        """
        threads = self.resolved_io_threads
        if self.io_scaling is IoThreadScaling.FIXED or not _core.can_scale():
            return None
        cpus = max(1, usable_cpus() // processes)
        most = min(threads, cpus)
        least = min(most, least if cpus > 2 else 1)
        return None if least == threads else (least, most)

    @property
    def resolved_handler_threads(self) -> int:
        return self.handler_threads or min(32, usable_cpus() + 4)


@dataclass(frozen=True, slots=True, kw_only=True)
class WorkersConfig:
    """Multi-process serving: ``processes`` > 1 forks workers sharing the ports via SO_REUSEPORT.

    ``run()`` raises :class:`~wirehawk.BindError` if a port is in use, for TCP
    also by a program that would share it: ``ListenConfig(reuse_port=True)`` allows that.

    Connections are spread over the workers by the kernel on Linux only; on
    macOS and other BSDs one worker receives all new connections, so extra
    processes add restart resilience there but not throughput.

    A worker that exits is restarted (``restart_on_crash``) after an
    exponential backoff: ``restart_backoff`` seconds, doubling per consecutive
    failure of the same slot up to ``restart_backoff_max``. A worker that ran
    longer than ``restart_reset_after`` seconds resets its slot's count. After
    ``max_rapid_restarts`` consecutive quick failures the slot is given up
    (logged as an error) and not restarted. A ``fork()`` that fails counts as
    such a failure. Once no worker is left because the last one failed,
    ``run()`` raises ``RuntimeError``.

    On shutdown the supervisor sends SIGTERM to the workers and SIGKILL to
    those still running ``ServerTimeouts.shutdown_grace + kill_after`` seconds
    later (the extra time covers cancelling handlers and the cleanup hooks).
    Workers whose supervisor was killed stop by themselves, in the same time.

    ``stall_timeout`` replaces a worker that still runs but is stuck: for so
    many seconds its event loop did not turn, or ``def`` handlers waited and
    none of them got a thread. The same goes for one in which something
    keeps the GIL. It gets SIGTERM, and SIGKILL as on shutdown, or already
    ``kill_after`` seconds later if it doesn't begin to stop. That counts as
    a failure of its slot. Off by default (``None``): it also ends a worker
    whose handlers block for that long on purpose. At least 1 second.
    """

    processes: int = 1
    restart_on_crash: bool = True
    restart_backoff: float = 0.1
    restart_backoff_max: float = 5.0
    restart_reset_after: float = 10.0
    max_rapid_restarts: int = 10
    kill_after: float = 10.0
    stall_timeout: float | None = None

    def __post_init__(self) -> None:
        _positive("processes", self.processes)
        _positive("max_rapid_restarts", self.max_rapid_restarts)
        for name in ("restart_backoff", "restart_backoff_max", "restart_reset_after", "kill_after"):
            check_duration(name, getattr(self, name), allow_zero=True)
        if self.stall_timeout is not None:
            check_duration("stall_timeout", self.stall_timeout)
            if self.stall_timeout < 1:
                raise ValueError(f"stall_timeout must be >= 1 second, got {self.stall_timeout!r}")
        if self.processes > 1 and os.name == "nt":
            raise ValueError("multiple worker processes are not supported on Windows")


@dataclass(frozen=True, slots=True, kw_only=True)
class CompressionConfig:
    """Automatic response compression (applies to complete, non-streamed bodies)."""

    enabled: bool = False
    min_size: int = 1024
    codings: Sequence[str] = ("br", "zstd", "gzip")  # server preference order
    level: int = -1  # codec default
    content_types: Sequence[str] = (
        "text/",
        "application/json",
        "application/javascript",
        "application/xml",
        "image/svg+xml",
    )

    def __post_init__(self) -> None:
        bad = set(self.codings) - {"br", "zstd", "gzip", "deflate"}
        if bad:
            raise ValueError(f"unsupported codings: {sorted(bad)}")


@dataclass(frozen=True, slots=True, kw_only=True)
class KernelTLSConfig:
    """Kernel TLS for large files (experimental, Linux only): ``ServerConfig(kernel_tls=KernelTLSConfig())``.

    The first file response of at least ``min_file_size`` bytes on an HTTP/1.x
    connection hands the encryption of what the server sends over to the
    kernel, and the file goes out with ``sendfile()``. The connection stays
    like that for its later responses. All else keeps the server's own TLS:
    connections without such a file, HTTP/2 and HTTP/3, ciphers that the
    kernel doesn't have, and every connection if the system has no kernel TLS,
    which the server logs as a warning when it starts.
    """

    #: Files of this size (for a range: the part that is sent) or more change
    #: the connection. Files of at most 256 KiB usually don't, whatever this
    #: says: they are sent together with their headers.
    min_file_size: int = 1024 * 1024

    def __post_init__(self) -> None:
        if isinstance(self.min_file_size, bool) or not isinstance(self.min_file_size, int):
            raise TypeError(f"min_file_size must be an int, not {type(self.min_file_size).__name__}")
        if not 0 < self.min_file_size < 2**63:
            raise ValueError(f"min_file_size must be > 0 and < 2**63, got {self.min_file_size!r}")


@dataclass(frozen=True, slots=True, kw_only=True)
class AccessLogConfig:
    """One log record per exchange on ``logger`` at ``level``.

    ``formatter(request, response, duration)`` replaces the built-in line
    (:func:`~wirehawk.web.format_access_log`): ``response`` is ``None`` for a
    WebSocket session or an aborted request (check ``request.aborted``).
    Duration is in seconds. A ``None`` result skips the line. It is always a
    plain ``def``, as it only makes the line. It runs on the thread that
    finished the exchange (event loop or handler thread), so it must be
    quick and thread-safe. It must escape
    client-controlled text itself (:func:`~wirehawk.web.log_safe`). If it
    raises (or returns something other than ``str``/``None``), the line is
    dropped and the error is logged on ``wirehawk.web`` with its traceback,
    at most once a minute; the response is not affected.
    """

    enabled: bool = False
    logger: str = "wirehawk.access"
    level: int = logging.INFO
    formatter: AccessLogFormatter | None = None

    def __post_init__(self) -> None:
        if self.formatter is not None and not callable(self.formatter):
            raise TypeError(f"formatter must be callable, got {type(self.formatter).__name__}")
        if self.formatter is not None and is_async_callable(self.formatter):
            raise TypeError("formatter must be a plain def: it only makes the line, and nothing awaits it")


class FrameOptions(StrEnum):
    """Who may show pages in a frame: the values of ``X-Frame-Options``."""

    #: Nobody.
    DENY = "DENY"
    #: Pages of the same origin.
    SAMEORIGIN = "SAMEORIGIN"


class ReferrerPolicy(StrEnum):
    """What browsers tell other pages about where a request came from: the values of ``Referrer-Policy``."""

    #: Nothing. Browsers then also send ``Origin: null`` with the forms of the page itself.
    NO_REFERRER = "no-referrer"
    #: The whole address, but nothing from HTTPS to HTTP.
    NO_REFERRER_WHEN_DOWNGRADE = "no-referrer-when-downgrade"
    #: Only the origin.
    ORIGIN = "origin"
    #: The whole address to the same origin, only the origin to others.
    ORIGIN_WHEN_CROSS_ORIGIN = "origin-when-cross-origin"
    #: The whole address to the same origin, nothing to others.
    SAME_ORIGIN = "same-origin"
    #: Only the origin, but nothing from HTTPS to HTTP.
    STRICT_ORIGIN = "strict-origin"
    #: The whole address to the same origin, only the origin to others, and nothing from HTTPS to HTTP.
    #: What browsers do without the header.
    STRICT_ORIGIN_WHEN_CROSS_ORIGIN = "strict-origin-when-cross-origin"
    #: The whole address to everyone, with paths and queries, also from HTTPS to HTTP.
    UNSAFE_URL = "unsafe-url"


_YEAR = 365 * 24 * 60 * 60


@dataclass(frozen=True, slots=True, kw_only=True)
class HSTSConfig:
    """``Strict-Transport-Security``: browsers use only HTTPS for this host from now on.

    They remember it for ``max_age`` seconds, whatever the server sends or
    runs later. Start with a short time. ``max_age=0`` makes them forget.
    """

    max_age: int = _YEAR
    #: Also for every subdomain, whoever runs it.
    include_subdomains: bool = False
    #: Ask to be built into browsers (https://hstspreload.org). Needs
    #: ``include_subdomains`` and at least a year, and takes months to undo.
    preload: bool = False

    def __post_init__(self) -> None:
        check_type("max_age", self.max_age, int)
        check_type("include_subdomains", self.include_subdomains, bool)
        check_type("preload", self.preload, bool)
        if isinstance(self.max_age, bool):
            raise TypeError("max_age must be an int (seconds), not bool")
        _positive("max_age", self.max_age, allow_zero=True)
        if self.preload and (not self.include_subdomains or self.max_age < _YEAR):
            raise ValueError(f"preload needs include_subdomains=True and a max_age of at least {_YEAR} (a year)")

    def _value(self) -> str:
        return (
            f"max-age={self.max_age}"
            f"{'; includeSubDomains' if self.include_subdomains else ''}"
            f"{'; preload' if self.preload else ''}"
        )


#: Headers of :class:`SecurityHeadersConfig` and the fields that set them: not for ``extra``.
_PRESET_FIELDS = {
    "x-content-type-options": None,  # always sent
    "referrer-policy": "referrer_policy",
    "x-frame-options": "frame_options",
    "permissions-policy": "permissions_policy",
    "content-security-policy": "content_security_policy",
    "strict-transport-security": "hsts",
}


@dataclass(frozen=True, slots=True, kw_only=True)
class SecurityHeadersConfig:
    """Security headers for every response: the application's and the errors the server sends itself.

    ``X-Content-Type-Options: nosniff`` and those below. A header the
    response already has (or, for the server's own errors, one in
    ``ServerConfig.error_headers``) is kept instead. Successful WebSocket
    handshakes (101) do not get them.

    >>> SecurityHeadersConfig(
    ...     referrer_policy=ReferrerPolicy.SAME_ORIGIN,
    ...     content_security_policy="default-src 'self'",
    ...     extra={"X-XSS-Protection": "0"},
    ... )
    """

    #: Who may show the pages in a frame: nobody, pages of the same origin, or
    #: ``None`` to send no ``X-Frame-Options``. To allow other origins, set
    #: that and ``content_security_policy="frame-ancestors ..."``.
    frame_options: FrameOptions | None = FrameOptions.DENY
    #: ``Referrer-Policy``; ``None``: not sent, browsers use their default. With
    #: ``NO_REFERRER`` they send ``Origin: null`` with a page's own forms.
    referrer_policy: ReferrerPolicy | None = ReferrerPolicy.NO_REFERRER
    #: ``Permissions-Policy``, such as ``"camera=(self), microphone=()"``. ``None``: not sent.
    permissions_policy: str | None = None
    #: ``Content-Security-Policy`` of the responses that set none. ``None``: not sent.
    content_security_policy: str | None = None
    #: ``Strict-Transport-Security``, on the application's responses over a
    #: connection with TLS only. ``None``: not sent.
    hsts: HSTSConfig | None = None
    #: More headers. Names and values follow the rules of ``error_headers``, each name once.
    extra: Mapping[str, str] | Sequence[tuple[str, str]] = ()
    #: What is sent: (lower-case name, field). The second set is for TLS connections.
    _plain: tuple[tuple[str, tuple[str, str]], ...] = field(init=False, repr=False, compare=False)
    _tls: tuple[tuple[str, tuple[str, str]], ...] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self.frame_options is not None and not isinstance(self.frame_options, FrameOptions):
            raise TypeError(
                "frame_options must be a FrameOptions (FrameOptions.DENY or FrameOptions.SAMEORIGIN) or None, "
                f"not {type(self.frame_options).__name__}"
            )
        if self.referrer_policy is not None and not isinstance(self.referrer_policy, ReferrerPolicy):
            raise TypeError(
                "referrer_policy must be a ReferrerPolicy (such as ReferrerPolicy.SAME_ORIGIN) or None, "
                f"not {type(self.referrer_policy).__name__}"
            )
        if self.hsts is not None:
            check_type("hsts", self.hsts, HSTSConfig)
        fields = [("X-Content-Type-Options", "nosniff")]
        if self.referrer_policy is not None:
            fields.append(("Referrer-Policy", self.referrer_policy.value))
        if self.frame_options is not None:
            fields.append(("X-Frame-Options", self.frame_options.value))
        for option, name, value in (
            ("permissions_policy", "Permissions-Policy", self.permissions_policy),
            ("content_security_policy", "Content-Security-Policy", self.content_security_policy),
        ):
            if value is None:
                continue
            check_type(option, value, str)
            if not value or not valid_field_value(value, ascii_only=True):
                raise ValueError(
                    f"{option} must be one line of visible ASCII, without spaces at its ends; None sends no {name}"
                )
            fields.append((name, value))
        extra = _static_headers("extra", self.extra)
        object.__setattr__(self, "extra", extra)
        names = set()
        for name, _ in extra:
            key = name.lower()
            if key in _PRESET_FIELDS:
                setting = _PRESET_FIELDS[key]
                raise ValueError(
                    f"extra: {name!r} is always 'nosniff' here"
                    if setting is None
                    else f"extra: set {name!r} with {setting} instead"
                )
            if key in names:
                raise ValueError(f"extra: {name!r} is there twice")
            names.add(key)
        fields += extra
        _static_headers("security_headers", fields)  # all of them together: the size
        plain = tuple((name.lower(), (name, value)) for name, value in fields)
        object.__setattr__(self, "_plain", plain)
        if self.hsts is not None:
            plain += (("strict-transport-security", ("Strict-Transport-Security", self.hsts._value())),)
        object.__setattr__(self, "_tls", plain)

    def _missing(self, headers: Sequence[tuple[str, str]], *, tls: bool = False) -> list[tuple[str, str]]:
        """The preset's fields that ``headers`` has under no spelling. ``tls``: for a connection with TLS."""
        present = {name.lower() for name, _ in headers}
        return [item for key, item in (self._tls if tls else self._plain) if key not in present]


#: The sections of a :class:`ServerConfig`: anything else would only fail in use, or be ignored.
_SECTIONS: dict[str, type] = {
    "limits": ServerLimits,
    "timeouts": ServerTimeouts,
    "http1": HTTP1Config,
    "http2": HTTP2Config,
    "http3": HTTP3Config,
    "execution": ExecutionConfig,
    "workers": WorkersConfig,
    "compression": CompressionConfig,
    "access_log": AccessLogConfig,
    "websocket": WebSocketConfig,
    "json": JSONCodec,
}


class SecurityPolicy(StrEnum):
    """A policy that :attr:`ServerConfig.report_only` can have. Each is called like the option that sets it."""

    #: ``ServerConfig.allowed_hosts``
    ALLOWED_HOSTS = "allowed_hosts"
    #: ``Application(cross_site=...)``
    CROSS_SITE = "cross_site"
    #: ``ServerLimits.max_requests_per_client``
    MAX_REQUESTS_PER_CLIENT = "max_requests_per_client"
    #: ``rate_limit`` of the routes and the application
    RATE_LIMIT = "rate_limit"


@dataclass(frozen=True, slots=True, kw_only=True)
class ServerConfig:
    """Complete server configuration."""

    listen: Sequence[ListenConfig] = (ListenConfig(),)
    limits: ServerLimits = field(default_factory=ServerLimits)
    timeouts: ServerTimeouts = field(default_factory=ServerTimeouts)
    http1: HTTP1Config = field(default_factory=HTTP1Config)
    http2: HTTP2Config = field(default_factory=HTTP2Config)
    http3: HTTP3Config = field(default_factory=HTTP3Config)
    execution: ExecutionConfig = field(default_factory=ExecutionConfig)
    workers: WorkersConfig = field(default_factory=WorkersConfig)
    compression: CompressionConfig = field(default_factory=CompressionConfig)
    access_log: AccessLogConfig = field(default_factory=AccessLogConfig)
    websocket: WebSocketConfig = field(default_factory=WebSocketConfig)
    json: JSONCodec = default_codec
    server_header: str = "wirehawk"  # "" omits the Server header
    date_header: bool = True
    debug: bool = False  # include tracebacks in 500 responses
    #: Headers added to the error responses the server sends itself, before
    #: the application sees the request (400, 408, 413, 414, 421, 431, 501, 505;
    #: see the server guide): ``Application.on_response_prepare`` does not run for
    #: them. Normalized to a tuple of ``(name, value)`` pairs.
    error_headers: Mapping[str, str] | Sequence[tuple[str, str]] = ()

    #: A preset of security headers for the application's responses and the
    #: server's own errors. ``None``: off.
    security_headers: SecurityHeadersConfig | None = None

    #: Reverse proxies whose ``X-Forwarded-For`` counts for
    #: ``Request.client_ip``: networks and addresses. Only list proxies that
    #: set or extend the header themselves. Empty: nobody's is believed.
    trusted_proxies: Sequence[str | IPv4Network | IPv6Network] = ()

    #: How many proxies a request passes at most: ``Request.client_ip`` reads
    #: that many entries of ``X-Forwarded-For``, from the right, and the last
    #: of them is the client even if it is in ``trusted_proxies``. Set it if
    #: that has networks in which clients can be, too. ``None``: no bound.
    proxy_hops: int | None = None

    #: The one origin clients use, such as ``"https://app.example"``:
    #: ``Request.public_origin`` and ``Request.public_url`` have it for every
    #: request, whatever its headers say. No path. Normalized (lower case,
    #: IDNA, no default port).
    public_origin: str | None = None

    #: The port clients use for HTTPS, where a request over plain HTTP is
    #: redirected (``plain_http`` of routes and applications). Set it if a router
    #: or container maps the port. ``None``: that of ``public_origin`` if it is
    #: https, else that of the listener with TLS, and 443 behind a proxy or
    #: without such a listener.
    https_port: int | None = None

    #: Take ``Request.public_origin`` and ``Request.public_url`` from the
    #: ``X-Forwarded-Proto`` and ``X-Forwarded-Host`` of ``trusted_proxies``.
    #: Only for proxies whose outermost one replaces both headers. With
    #: ``proxy_hops`` they count only if the request passed that many proxies.
    forwarded_origin: bool = False

    #: Answer 400, before middlewares and handlers, to ``Forwarded``,
    #: ``X-Real-IP`` and ``X-Forwarded-*`` from peers that are not in
    #: ``trusted_proxies``. From these, to an ``X-Forwarded-For`` with an entry
    #: that is no IP address or with fewer proxies than ``proxy_hops``, and with
    #: ``forwarded_origin`` to an invalid or repeated ``X-Forwarded-Proto`` or
    #: ``X-Forwarded-Host``.
    strict_forwarded: bool = False

    #: Answer 404, before middlewares and handlers, to a path with an encoded
    #: slash, a backslash (encoded or not), an empty segment (``//``) or a
    #: ``.`` or ``..`` segment (encoded or not).
    strict_paths: bool = False

    #: The hosts that requests may name in ``Host`` or ``:authority``: names, ``"*.app.example"`` for all
    #: below one (but not itself) and IP addresses, without a port, or ``HostGroup.IP_ADDRESSES`` for all
    #: of these. The server answers others with 421 before the application sees them. That stops sites
    #: whose name resolves to this server's address (DNS rebinding). Normalized (lower case, IDNA).
    #: ``None``: every host.
    allowed_hosts: Collection[str | HostGroup] | None = None

    #: Policies to try out: what they would refuse is served, and ``Application(on_security_event=...)``
    #: gets an event with the outcome ``REPORTED``. They protect nothing meanwhile. Empty: all are enforced.
    report_only: Collection[SecurityPolicy] = frozenset()

    #: Default bytes per file response chunk, including static files.
    file_chunk_size: int = DEFAULT_FILE_CHUNK_SIZE

    #: Experimental: let the Linux kernel encrypt large files sent over TLS
    #: with HTTP/1.x, see :class:`KernelTLSConfig`. ``None``: off.
    kernel_tls: KernelTLSConfig | None = None

    #: What becomes of a handler whose client went away before it answered:
    #: see :class:`ClientDisconnect`. ``CANCEL`` cancels ``async def`` handlers
    #: and skips ``def`` handlers that have not started yet, so an application
    #: may have both kinds.
    client_disconnect: ClientDisconnect = ClientDisconnect.CONTINUE

    #: ``trusted_proxies`` as every request needs them, see ``pack_networks()``.
    _trusted: bytes = field(init=False, repr=False, compare=False, default=b"")

    def __post_init__(self) -> None:
        for name, expected in _SECTIONS.items():
            check_type(name, getattr(self, name), expected)
        if isinstance(self.listen, (str, bytes)) or not isinstance(self.listen, Sequence):
            raise TypeError(f"listen must be a sequence of ListenConfig, not {type(self.listen).__name__}")
        for i, spec in enumerate(self.listen):
            check_type(f"listen[{i}]", spec, ListenConfig)
        validate_chunk_size(self.file_chunk_size, "file_chunk_size")
        if self.kernel_tls is not None:
            if not isinstance(self.kernel_tls, KernelTLSConfig):
                raise TypeError(f"kernel_tls must be a KernelTLSConfig or None, not {type(self.kernel_tls).__name__}")
            if not self.http1.enabled:
                raise ValueError("kernel_tls is for HTTP/1.x only, which http1 disables: remove one of them")
        object.__setattr__(self, "error_headers", _static_headers("error_headers", self.error_headers))
        if self.security_headers is not None and not isinstance(self.security_headers, SecurityHeadersConfig):
            raise TypeError(f"security_headers must be a SecurityHeadersConfig or None, got {self.security_headers!r}")
        trusted = networks("trusted_proxies", self.trusted_proxies)
        object.__setattr__(self, "trusted_proxies", trusted)
        object.__setattr__(self, "_trusted", pack_networks(trusted))
        if self.proxy_hops is not None:
            if isinstance(self.proxy_hops, bool) or not isinstance(self.proxy_hops, int):
                raise TypeError(f"proxy_hops must be an int or None, not {type(self.proxy_hops).__name__}")
            _positive("proxy_hops", self.proxy_hops)
        if not isinstance(self.client_disconnect, ClientDisconnect):
            raise TypeError(
                f"client_disconnect must be a ClientDisconnect (CONTINUE or CANCEL), not {self.client_disconnect!r}"
            )
        if not isinstance(self.strict_forwarded, bool):
            raise TypeError(f"strict_forwarded must be a bool, not {type(self.strict_forwarded).__name__}")
        self._check_origin()
        self._check_https_port()
        if self.allowed_hosts is not None:
            object.__setattr__(self, "allowed_hosts", _allowed_hosts(self.allowed_hosts))
        self._check_report_only()
        if not self.listen:
            raise ValueError("at least one ListenConfig is required")
        if not (self.http1.enabled or self.http2.enabled or self.uses_http3):
            raise ValueError("all HTTP versions are disabled")
        for i, spec in enumerate(self.listen):
            self._check_versions(f"listen[{i}]", spec)
        if self.server_header != "" and not valid_field_value(self.server_header, ascii_only=True):
            raise ValueError(
                f"invalid server_header {self.server_header!r} "
                "(visible ASCII, spaces only between characters, no control characters)"
            )
        if self.workers.processes > 1:
            for spec in self.listen:
                if spec.port == 0:
                    raise ValueError("multi-process workers need fixed ports (port=0 given)")

    def _check_report_only(self) -> None:
        policies = self.report_only
        if isinstance(policies, str) or not isinstance(policies, Collection):
            raise TypeError(f"report_only must be a collection of SecurityPolicy, not {type(policies).__name__}")
        for policy in policies:
            if not isinstance(policy, SecurityPolicy):
                raise TypeError(f"report_only: expected a SecurityPolicy, got {policy!r}")
        object.__setattr__(self, "report_only", frozenset(policies))
        for policy, option, is_set in (
            (SecurityPolicy.ALLOWED_HOSTS, "allowed_hosts", self.allowed_hosts is not None),
            (
                SecurityPolicy.MAX_REQUESTS_PER_CLIENT,
                "limits.max_requests_per_client",
                bool(self.limits.max_requests_per_client),
            ),
        ):
            if policy in self.report_only and not is_set:
                raise ValueError(
                    f"report_only lists {policy.name}, but {option} is not set: set it, or remove the policy"
                )

    def _check_origin(self) -> None:
        if not isinstance(self.forwarded_origin, bool):
            raise TypeError(f"forwarded_origin must be a bool, not {type(self.forwarded_origin).__name__}")
        if self.forwarded_origin and not self.trusted_proxies:
            raise ValueError("forwarded_origin needs trusted_proxies: nobody's headers are believed without")
        if self.public_origin is None:
            return
        if not isinstance(self.public_origin, str):
            raise TypeError(f"public_origin must be a str or None, not {type(self.public_origin).__name__}")
        if self.forwarded_origin:
            raise ValueError("public_origin and forwarded_origin exclude each other: a fixed origin needs no headers")
        try:
            object.__setattr__(self, "public_origin", parse_origin(self.public_origin))
        except ValueError as exc:
            raise ValueError(f"public_origin: {exc}") from None

    def _check_https_port(self) -> None:
        port, origin = self.https_port, self.public_origin
        if port is None:
            return
        if isinstance(port, bool) or not isinstance(port, int):
            raise TypeError(f"https_port must be an int or None, not {type(port).__name__}")
        if not 1 <= port <= 65535:
            raise ValueError(f"https_port must be 1-65535, got {port}")
        if origin is not None and origin.startswith("https:") and URL.parse(origin).effective_port != port:
            raise ValueError(
                f"https_port and public_origin name different ports ({port}, {origin}): leave https_port out"
            )

    @property
    def _https_unclear(self) -> bool:
        """Whether nothing tells which of several ports clients use for HTTPS."""
        if self.https_port is not None or (self.public_origin or "").startswith("https:"):
            return False
        ports = [spec.port for spec in self.listen if spec.tls is not None]
        return len(set(ports)) > 1 or ports.count(0) > 1  # each 0 gets a port of its own

    def _check_versions(self, which: str, spec: ListenConfig) -> None:
        """Refuse a listener that would accept connections but serve no HTTP version on them."""
        if self.http1.enabled:
            return
        where = f"{which} ({f'[{spec.host}]' if ':' in spec.host else spec.host}:{spec.port})"
        if spec.tls is None:
            if not (self.http2.enabled and self.http2.cleartext):
                raise ValueError(
                    f"{where}: no HTTP version for a plaintext listener: enable http1, or http2 with http2.cleartext"
                )
        elif not (self.http2.enabled or spec.http3):
            raise ValueError(f"{where}: no HTTP version for a TLS listener: enable http1 or http2, or set http3=True")

    @property
    def uses_http3(self) -> bool:
        return any(spec.http3 for spec in self.listen)

    def to_native(self) -> _core.ServerConfig:
        n = _core.ServerConfig()
        limits = self.limits.to_native()
        # All clients of a proxy connect from its address.
        limits.exempt_clients = [*limits.exempt_clients, *map(str, self.trusted_proxies)]
        n.limits = limits
        n.timeouts = self.timeouts.to_native()
        n.http1 = self.http1.to_native()
        n.http2 = self.http2.to_native()
        n.http3 = self.http3.to_native(self.uses_http3)
        n.server_header = self.server_header
        n.date_header = self.date_header
        n.file_threads = self.execution.file_threads
        n.watch_clients = self.client_disconnect is ClientDisconnect.CANCEL
        if self.kernel_tls is not None:
            n.kernel_tls_min_file = self.kernel_tls.min_file_size
        errors = list(_static_headers("error_headers", self.error_headers))
        if self.security_headers is not None:
            errors += self.security_headers._missing(errors)
        n.error_headers = errors
        if SecurityPolicy.ALLOWED_HOSTS not in self.report_only:  # otherwise the dispatcher looks at the host
            n.allowed_hosts = native_hosts(self.allowed_hosts)
        return n

    def alpn(self) -> list[str]:
        protos: list[str] = []
        if self.http2.enabled:
            protos.append("h2")
        if self.http1.enabled:
            protos.append("http/1.1")
        return protos

    def build_tls(self, spec: ListenConfig) -> ListenerTLS:
        """Native TLS contexts for one listener."""
        if spec.tls is None:
            return ListenerTLS()
        tcp = spec.tls.build(server=True, alpn=self.alpn())
        # The native side forces TLS 1.3 for QUIC contexts.
        quic = spec.tls.build(server=True, alpn=["h3"], quic=True) if spec.http3 else None
        return ListenerTLS(tcp=tcp, quic=quic)


@dataclass(frozen=True, slots=True, kw_only=True)
class HardenedServerConfig(ServerConfig):
    """A :class:`ServerConfig` with stricter defaults, for a server that faces the internet.

    Only the defaults below differ. A setting you pass wins, and a section
    such as ``limits`` replaces the one here as a whole. Only the origins of
    WebSockets stay checked: with ``websocket.allowed_origins=None`` no web
    page may open one, as without a ``websocket`` section. What depends on the
    deployment or the application stays yours: ``trusted_proxies``,
    ``public_origin``, ``allowed_hosts`` and the ``auth``, ``networks``, ``login_protection``,
    ``cors`` and ``middlewares`` of the :class:`Application`.

    >>> app = Application(config=HardenedServerConfig(trusted_proxies=["192.0.2.10"]))
    """

    #: Small bodies: raise ``max_body_size`` for the routes that need more.
    #: Clients behind a proxy that is not in ``trusted_proxies`` share its connections.
    limits: ServerLimits = field(
        default_factory=lambda: ServerLimits(max_body_size=1024 * 1024, max_connections_per_client=100)
    )
    #: No client sends a body for hours: raise ``body_total_timeout`` for the routes that take large uploads.
    timeouts: ServerTimeouts = field(default_factory=lambda: ServerTimeouts(body_total=300))
    #: No web page may open a WebSocket until its origin is listed; ``{"*"}`` allows every one.
    websocket: WebSocketConfig = field(default_factory=lambda: WebSocketConfig(allowed_origins=()))
    security_headers: SecurityHeadersConfig | None = field(default_factory=SecurityHeadersConfig)
    strict_paths: bool = True

    def __post_init__(self) -> None:
        check_type("websocket", self.websocket, WebSocketConfig)
        if self.websocket.allowed_origins is None:  # not set: a section for something else must not open this
            object.__setattr__(self, "websocket", replace(self.websocket, allowed_origins=()))
        ServerConfig.__post_init__(self)  # no super(): slots=True makes another class


@dataclass(frozen=True, slots=True)
class ListenerTLS:
    """Native TLS contexts of one listener: TCP (HTTP/1.1, HTTP/2) and QUIC (HTTP/3); ``None`` = plaintext/off."""

    tcp: _core.TlsContext | None = None
    quic: _core.TlsContext | None = None
