"""
wirehawk native engine (C++23 / Asio / AWS-LC / nghttp2 / ngtcp2 / nghttp3)
"""

import asyncio
from collections.abc import (
    Buffer,
    Callable,
    Iterable,
    Iterator,
    Sequence
)
import socket
from typing import Any


tls_library: str

http2_library: str

http3_library: str

quic_library: str

def set_error_factory(factory: Callable[[int, str, int, int], BaseException]) -> None:
    """
    Register factory(kind: int, message: str, detail: int, os_errno: int) -> Exception used for native errors.
    """

class Engine:
    @property
    def threads(self) -> int: ...

    @property
    def serving(self) -> tuple[int, int, int]:
        """
        How many threads serve the loops now, and how often one was added and taken away.
        """

    def count_python(self, workers: WorkerPool | None, this_thread: bool) -> None:
        """
        The threads that run Python code for what the engine serves: `workers`, and the calling one. While
        they are the limit, the engine adds no I/O threads.
        """

    def stop(self) -> None: ...

def can_scale() -> bool:
    """new_engine() takes `least` and `most` here."""

def new_engine(threads: int, least: int = 0, most: int = 0) -> Engine:
    """
    `threads` event loops. Each has a thread of its own, or, with `most`, between `least` and `most`
    threads serve them all, by the load (where can_scale() is false: as without).
    """

class Bridge:
    def __init__(self) -> None: ...

    @property
    def fd(self) -> int: ...

    def drain(self) -> bool:
        """True if its time was over: more may wait."""

    def set_signal(self, fn: Callable[[], object] | None) -> None: ...

    def close(self) -> None: ...

    def share(self) -> object:
        """
        An object that owns a native reference to this bridge. While it lives, native calls that are
        passed the bridge share that reference instead of taking (and giving back, on an I/O thread
        and with the GIL) one of their own.
        """

class TlsOptions:
    def __init__(self) -> None: ...

    @property
    def server(self) -> bool: ...

    @server.setter
    def server(self, arg: bool, /) -> None: ...

    @property
    def verify(self) -> bool: ...

    @verify.setter
    def verify(self, arg: bool, /) -> None: ...

    @property
    def check_hostname(self) -> bool: ...

    @check_hostname.setter
    def check_hostname(self, arg: bool, /) -> None: ...

    @property
    def use_system_store(self) -> bool: ...

    @use_system_store.setter
    def use_system_store(self, arg: bool, /) -> None: ...

    @property
    def ca_file(self) -> str: ...

    @ca_file.setter
    def ca_file(self, arg: str, /) -> None: ...

    @property
    def ca_dir(self) -> str: ...

    @ca_dir.setter
    def ca_dir(self, arg: str, /) -> None: ...

    @property
    def ca_data(self) -> str: ...

    @ca_data.setter
    def ca_data(self, arg: str, /) -> None: ...

    @property
    def pins_sha256(self) -> list[str]: ...

    @pins_sha256.setter
    def pins_sha256(self, arg: Sequence[str], /) -> None: ...

    @property
    def cert_file(self) -> str: ...

    @cert_file.setter
    def cert_file(self, arg: str, /) -> None: ...

    @property
    def key_file(self) -> str: ...

    @key_file.setter
    def key_file(self, arg: str, /) -> None: ...

    @property
    def cert_data(self) -> str: ...

    @cert_data.setter
    def cert_data(self, arg: str, /) -> None: ...

    @property
    def key_data(self) -> str: ...

    @key_data.setter
    def key_data(self, arg: str, /) -> None: ...

    @property
    def key_password(self) -> str: ...

    @key_password.setter
    def key_password(self, arg: str, /) -> None: ...

    @property
    def pkcs12_file(self) -> str: ...

    @pkcs12_file.setter
    def pkcs12_file(self, arg: str, /) -> None: ...

    def set_pkcs12_data(self, arg: bytes, /) -> None: ...

    @property
    def pkcs12_password(self) -> str: ...

    @pkcs12_password.setter
    def pkcs12_password(self, arg: str, /) -> None: ...

    @property
    def client_auth(self) -> str: ...

    @client_auth.setter
    def client_auth(self, arg: str, /) -> None: ...

    @property
    def min_version(self) -> int: ...

    @min_version.setter
    def min_version(self, arg: int, /) -> None: ...

    @property
    def max_version(self) -> int: ...

    @max_version.setter
    def max_version(self, arg: int, /) -> None: ...

    @property
    def ciphers(self) -> str: ...

    @ciphers.setter
    def ciphers(self, arg: str, /) -> None: ...

    @property
    def alpn(self) -> list[str]: ...

    @alpn.setter
    def alpn(self, arg: Sequence[str], /) -> None: ...

    @property
    def keylog_file(self) -> str: ...

    @keylog_file.setter
    def keylog_file(self, arg: str, /) -> None: ...

    @property
    def quic(self) -> bool: ...

    @quic.setter
    def quic(self, arg: bool, /) -> None: ...

class TlsContext:
    @staticmethod
    def create(options: TlsOptions) -> TlsContext: ...

    def _stop_keylog(self) -> None: ...

class TlsInfo:
    @property
    def version(self) -> str: ...

    @property
    def cipher(self) -> str: ...

    @property
    def alpn(self) -> str: ...

    @property
    def sni(self) -> str: ...

    @property
    def session_reused(self) -> bool: ...

    @property
    def peer_cert_der(self, /) -> bytes | None: ...

    @property
    def peer_chain_der(self, /) -> list[bytes]: ...

def encode(encoding: str, data: bytes, level: int = -1) -> bytes: ...

class FileRing:
    def __init__(self) -> None: ...

    @property
    def fd(self) -> int: ...

    def submit(self, arg0: int, arg1: int, arg2: int, /) -> int: ...

    def front(self) -> int: ...

    def finish(self) -> bytes | None: ...

class WsOptions:
    def __init__(self) -> None: ...

    @property
    def max_message_size(self) -> int: ...

    @max_message_size.setter
    def max_message_size(self, arg: int, /) -> None: ...

    @property
    def max_queue(self) -> int: ...

    @max_queue.setter
    def max_queue(self, arg: int, /) -> None: ...

    @property
    def max_queue_bytes(self) -> int: ...

    @max_queue_bytes.setter
    def max_queue_bytes(self, arg: int, /) -> None: ...

    @property
    def write_timeout(self) -> float: ...

    @write_timeout.setter
    def write_timeout(self, arg: float, /) -> None: ...

    @property
    def max_decompressed_ratio(self) -> int: ...

    @max_decompressed_ratio.setter
    def max_decompressed_ratio(self, arg: int, /) -> None: ...

    @property
    def ping_interval(self) -> float: ...

    @ping_interval.setter
    def ping_interval(self, arg: float, /) -> None: ...

    @property
    def ping_timeout(self) -> float: ...

    @ping_timeout.setter
    def ping_timeout(self, arg: float, /) -> None: ...

    @property
    def close_timeout(self) -> float: ...

    @close_timeout.setter
    def close_timeout(self, arg: float, /) -> None: ...

    @property
    def compress(self) -> bool: ...

    @compress.setter
    def compress(self, arg: bool, /) -> None: ...

    @property
    def server_max_window_bits(self) -> int: ...

    @server_max_window_bits.setter
    def server_max_window_bits(self, arg: int, /) -> None: ...

    @property
    def client_max_window_bits(self) -> int: ...

    @client_max_window_bits.setter
    def client_max_window_bits(self, arg: int, /) -> None: ...

    @property
    def server_no_context_takeover(self) -> bool: ...

    @server_no_context_takeover.setter
    def server_no_context_takeover(self, arg: bool, /) -> None: ...

    @property
    def client_no_context_takeover(self) -> bool: ...

    @client_no_context_takeover.setter
    def client_no_context_takeover(self, arg: bool, /) -> None: ...

    @property
    def compress_threshold(self) -> int: ...

    @compress_threshold.setter
    def compress_threshold(self, arg: int, /) -> None: ...

def ws_accept_key(arg: str, /) -> str: ...

def ws_valid_key(arg: str, /) -> bool: ...

def ws_negotiate_deflate(offer: str, options: WsOptions) -> tuple[bool, str, WsOptions]: ...

class WebSocket:
    @property
    def closed(self) -> bool: ...

    @property
    def close_code(self) -> int: ...

    @property
    def close_reason(self) -> str | None: ...

    @property
    def ended(self) -> bool:
        """end() was called: no message is for the handler any more."""

    @property
    def failure(self) -> str | None: ...

    def receive(self, bridge: Bridge, future: asyncio.Future[tuple[int, str | bytes | None, int, str]], drain: bool = False) -> int: ...

    def take(self) -> tuple[int, str | bytes | None, int, str] | None:
        """
        The next message if one waits already; not while a `receive` has not been answered.
        """

    def interrupt_receive(self) -> None: ...

    def receive_sync(self, timeout: float | None = None, drain: bool = False) -> tuple[int, str | bytes | None, int, str] | None: ...

    def send(self, opcode: int, data: Buffer | str, bridge: Bridge, future: asyncio.Future[None] | None) -> None: ...

    def try_send(self, opcode: int, data: Buffer | str) -> bool:
        """
        Queue a text or binary message; false if the session has ended or enough wait to be written: use `send`.
        """

    def send_sync(self, opcode: int, data: Buffer | str) -> None: ...

    def set_max_message_size(self, size: int) -> None: ...

    def close(self, code: int, reason: str, bridge: Bridge, future: asyncio.Future[None] | None) -> None: ...

    def close_sync(self, code: int, reason: str) -> None: ...

    def end(self, code: int, reason: str) -> None:
        """
        Close the session from outside of its handler: nothing the peer sent reaches a receive() any more, which gets CLOSE at once. Never blocks.
        """

    def abort(self) -> None: ...

def relay_websockets(a: WebSocket, b: WebSocket, bridge: Bridge, future: asyncio.Future[None]) -> None:
    """
    Pass messages and the closing on in both directions; the future is done once both sessions have ended.
    """

def relay_websockets_sync(a: WebSocket, b: WebSocket) -> None:
    """Blocking :func:`relay_websockets`."""

class StreamLoop:
    def retire(self) -> None:
        """
        End the loop: its connections are lost and nothing of it runs afterwards. From any thread; idempotent.
        """

    @property
    def retired(self) -> bool: ...

class LoopStream:
    def feed(self, data: bytes) -> None:
        """What the peer sent."""

    def eof(self) -> None:
        """The peer sends no more."""

    def lost(self) -> None:
        """The connection is gone."""

    def pause(self, paused: bool) -> None:
        """The peer takes no more output for now, or again."""

    @property
    def ended(self) -> bool: ...

class BlockingStream:
    def read(self) -> bytes:
        """
        Wait for the next bytes for the peer. b'' once the connection has ended and all was read; ConnectionResetError if the server gave it up in the middle of a response.
        """

    def write(self, data: bytes) -> None:
        """
        What the peer sent. Waits while the connection has enough input; BrokenPipeError once it has ended.
        """

    def write_eof(self) -> None:
        """The peer sends no more."""

    def close(self) -> None:
        """The connection is gone. Releases read() and write() of other threads."""

    @property
    def ended(self) -> bool: ...

def check_response_head(status: int, headers: Iterable[tuple[str | bytes, str | bytes]]) -> None:
    """
    Raise the ValueError with which an exchange refuses this head (for mocked requests).
    """

def cgi_variables(into: dict[str, Any], prefix: int, scheme: str, method: str, target: str, version: str, authority: str, remote: tuple[str, int], local: tuple[str, int], headers: Iterable[tuple[str | bytes, str | bytes]]) -> None:
    """Exchange.cgi_variables() without an exchange (for mocked requests)."""

class ServerLimits:
    def __init__(self) -> None: ...

    @property
    def max_request_line(self) -> int: ...

    @max_request_line.setter
    def max_request_line(self, arg: int, /) -> None: ...

    @property
    def max_header_size(self) -> int: ...

    @max_header_size.setter
    def max_header_size(self, arg: int, /) -> None: ...

    @property
    def max_headers(self) -> int: ...

    @max_headers.setter
    def max_headers(self, arg: int, /) -> None: ...

    @property
    def max_body_size(self) -> int: ...

    @max_body_size.setter
    def max_body_size(self, arg: int, /) -> None: ...

    @property
    def inline_body_limit(self) -> int: ...

    @inline_body_limit.setter
    def inline_body_limit(self, arg: int, /) -> None: ...

    @property
    def body_high_water(self) -> int: ...

    @body_high_water.setter
    def body_high_water(self, arg: int, /) -> None: ...

    @property
    def max_connections(self) -> int: ...

    @max_connections.setter
    def max_connections(self, arg: int, /) -> None: ...

    @property
    def max_connections_per_client(self) -> int: ...

    @max_connections_per_client.setter
    def max_connections_per_client(self, arg: int, /) -> None: ...

    @property
    def max_websockets(self) -> int: ...

    @max_websockets.setter
    def max_websockets(self, arg: int, /) -> None: ...

    @property
    def client_ipv6_prefix(self) -> int: ...

    @client_ipv6_prefix.setter
    def client_ipv6_prefix(self, arg: int, /) -> None: ...

    @property
    def exempt_clients(self) -> list[str]: ...

    @exempt_clients.setter
    def exempt_clients(self, arg: Sequence[str], /) -> None: ...

class ServerTimeouts:
    def __init__(self) -> None: ...

    @property
    def keepalive(self) -> float: ...

    @keepalive.setter
    def keepalive(self, arg: float, /) -> None: ...

    @property
    def request_header(self) -> float: ...

    @request_header.setter
    def request_header(self, arg: float, /) -> None: ...

    @property
    def body_read(self) -> float: ...

    @body_read.setter
    def body_read(self, arg: float, /) -> None: ...

    @property
    def body_total(self) -> float: ...

    @body_total.setter
    def body_total(self, arg: float, /) -> None: ...

    @property
    def write(self) -> float: ...

    @write.setter
    def write(self, arg: float, /) -> None: ...

    @property
    def tls_handshake(self) -> float: ...

    @tls_handshake.setter
    def tls_handshake(self, arg: float, /) -> None: ...

class Http1Settings:
    def __init__(self) -> None: ...

    @property
    def enabled(self) -> bool: ...

    @enabled.setter
    def enabled(self, arg: bool, /) -> None: ...

    @property
    def keepalive(self) -> bool: ...

    @keepalive.setter
    def keepalive(self, arg: bool, /) -> None: ...

    @property
    def max_pipelined(self) -> int: ...

    @max_pipelined.setter
    def max_pipelined(self, arg: int, /) -> None: ...

class Http2Settings:
    def __init__(self) -> None: ...

    @property
    def enabled(self) -> bool: ...

    @enabled.setter
    def enabled(self, arg: bool, /) -> None: ...

    @property
    def cleartext(self) -> bool: ...

    @cleartext.setter
    def cleartext(self, arg: bool, /) -> None: ...

    @property
    def max_concurrent_streams(self) -> int: ...

    @max_concurrent_streams.setter
    def max_concurrent_streams(self, arg: int, /) -> None: ...

    @property
    def initial_window_size(self) -> int: ...

    @initial_window_size.setter
    def initial_window_size(self, arg: int, /) -> None: ...

    @property
    def connection_window_size(self) -> int: ...

    @connection_window_size.setter
    def connection_window_size(self, arg: int, /) -> None: ...

    @property
    def max_frame_size(self) -> int: ...

    @max_frame_size.setter
    def max_frame_size(self, arg: int, /) -> None: ...

    @property
    def max_header_list_size(self) -> int: ...

    @max_header_list_size.setter
    def max_header_list_size(self, arg: int, /) -> None: ...

    @property
    def enable_connect_protocol(self) -> bool: ...

    @enable_connect_protocol.setter
    def enable_connect_protocol(self, arg: bool, /) -> None: ...

    @property
    def max_rst_per_second(self) -> int: ...

    @max_rst_per_second.setter
    def max_rst_per_second(self, arg: int, /) -> None: ...

class Http3Settings:
    def __init__(self) -> None: ...

    @property
    def enabled(self) -> bool: ...

    @enabled.setter
    def enabled(self, arg: bool, /) -> None: ...

    @property
    def max_streams_bidi(self) -> int: ...

    @max_streams_bidi.setter
    def max_streams_bidi(self, arg: int, /) -> None: ...

    @property
    def idle_timeout(self) -> float: ...

    @idle_timeout.setter
    def idle_timeout(self, arg: float, /) -> None: ...

    @property
    def initial_max_data(self) -> int: ...

    @initial_max_data.setter
    def initial_max_data(self, arg: int, /) -> None: ...

    @property
    def initial_max_stream_data(self) -> int: ...

    @initial_max_stream_data.setter
    def initial_max_stream_data(self, arg: int, /) -> None: ...

    @property
    def alt_svc_max_age(self) -> int: ...

    @alt_svc_max_age.setter
    def alt_svc_max_age(self, arg: int, /) -> None: ...

    @property
    def alt_svc_port(self) -> int: ...

    @alt_svc_port.setter
    def alt_svc_port(self, arg: int, /) -> None: ...

    @property
    def enable_connect_protocol(self) -> bool: ...

    @enable_connect_protocol.setter
    def enable_connect_protocol(self, arg: bool, /) -> None: ...

class HostList:
    """
    The hosts of ServerConfig.allowed_hosts, normalized as in there; "[*]" is every IP address.
    """

    def __init__(self, hosts: Sequence[str]) -> None: ...

    def allows(self, authority: str) -> bool:
        """
        Whether a request with this authority (Host, :authority) names one of them.
        """

class RefusalCounter:
    """
    Counts per reason and client what the server refuses before a handler runs. The reasons are the values of wirehawk.web.RefusalReason.
    """

    def __init__(self, max_groups: int, client_ipv6_prefix: int, trusted_proxies: Sequence[str]) -> None: ...

    def count(self, reason: str, client: str) -> None:
        """Count one refusal of `client`, an IP address."""

    def take(self) -> list[tuple[str, bytes | None, int]]:
        """
        (reason, client, count) of what was counted since the last call. The client is the packed address, of an IPv6 network the first one. None: unknown, a trusted proxy, or past `max_groups`.
        """

class ServerConfig:
    def __init__(self) -> None: ...

    @property
    def limits(self) -> ServerLimits: ...

    @limits.setter
    def limits(self, arg: ServerLimits, /) -> None: ...

    @property
    def timeouts(self) -> ServerTimeouts: ...

    @timeouts.setter
    def timeouts(self, arg: ServerTimeouts, /) -> None: ...

    @property
    def http1(self) -> Http1Settings: ...

    @http1.setter
    def http1(self, arg: Http1Settings, /) -> None: ...

    @property
    def http2(self) -> Http2Settings: ...

    @http2.setter
    def http2(self, arg: Http2Settings, /) -> None: ...

    @property
    def http3(self) -> Http3Settings: ...

    @http3.setter
    def http3(self, arg: Http3Settings, /) -> None: ...

    @property
    def server_header(self) -> str: ...

    @server_header.setter
    def server_header(self, arg: str, /) -> None: ...

    @property
    def date_header(self) -> bool: ...

    @date_header.setter
    def date_header(self, arg: bool, /) -> None: ...

    @property
    def file_threads(self) -> int: ...

    @file_threads.setter
    def file_threads(self, arg: int, /) -> None: ...

    @property
    def allowed_hosts(self) -> list[str]: ...

    @allowed_hosts.setter
    def allowed_hosts(self, arg: Sequence[str], /) -> None: ...

    @property
    def kernel_tls_min_file(self) -> int: ...

    @kernel_tls_min_file.setter
    def kernel_tls_min_file(self, arg: int, /) -> None: ...

    @property
    def error_headers(self) -> list[tuple[str, str]]: ...

    @error_headers.setter
    def error_headers(self, arg: Sequence[tuple[str, str]], /) -> None: ...

    @property
    def refusals(self, /) -> RefusalCounter | None: ...

    @refusals.setter
    def refusals(self, arg: RefusalCounter | None, /) -> None: ...

    @property
    def watch_clients(self) -> bool:
        """
        Without a bridge: whether every exchange is watched from its dispatch on, so that the first read of `Exchange.disconnected` tells. (With one, `on_disconnect` does that.)
        """

    @watch_clients.setter
    def watch_clients(self, arg: bool, /) -> None: ...

def kernel_tls_available() -> bool:
    """
    Whether this system has kernel TLS: Linux with its `tls` module loaded.
    """

class FileRange:
    """
    Part of a file for Exchange.respond_file(). The constructor duplicates `fd`.
    """

    def __init__(self, fd: int, offset: int, length: int, chunk_size: int) -> None: ...

    def split(self, parts: Sequence[tuple[bytes, int, int]], end: bytes) -> None:
        """
        Send these parts of the file instead: (what goes before it, offset, length), and `end` after the last one.
        """

class Content:
    """
    What a native thread read of a file. Exchange.respond() sends it without a copy.
    """

    def __len__(self) -> int: ...

    def __bytes__(self) -> bytes: ...

    def part(self, offset: int, length: int) -> Content:
        """A part of it, which shares the memory."""

class FoundFile:
    """What find_file() found, with the names of os.stat_result."""

    @property
    def st_mode(self) -> int: ...

    @property
    def st_size(self) -> int: ...

    @property
    def st_mtime_ns(self) -> int: ...

    @property
    def is_index(self) -> bool:
        """The path is a directory, and this its index file."""

    @property
    def variant(self) -> int:
        """Which of the `variants` it is; -1: the file itself."""

    @property
    def content(self) -> Content | None:
        """The whole file, or None if it was not read."""

    def detach(self) -> int | None:
        """
        The descriptor of a file that is too large to be read, once: the caller closes it. None: it isn't open.
        """

    @property
    def is_open(self) -> bool: ...

    def close(self) -> None:
        """Close the file if it is still open."""

    def range(self, offset: int, length: int, chunk_size: int) -> FileRange:
        """
        Part of the open file for Exchange.respond_file(), which takes its descriptor.
        """

def find_file(root: bytes, path: bytes, index: bytes | None, max_read: int, variants: Sequence[str] = []) -> FoundFile | None:
    """
    The regular file `path` below the directory `root` (`index`: if that is a directory, this one in it), without following symlinks. Its content comes with it if it has at most `max_read` bytes; a larger one is open (-1: neither). The first file next to it with one of the suffixes `variants` takes its place. Blocks.
    """

def _openat2(state: int | None = None) -> int | None:
    """
    For the tests only: how find_file() uses openat2(), and set that. None: this build doesn't have it.
    """

class FileWorkers:
    """Threads for file system calls, without the GIL. Started on demand."""

    def __init__(self, threads: int) -> None: ...

    def find_file(self, root: bytes, path: bytes, index: bytes | None, max_read: int, bridge: Bridge, future: asyncio.Future[FoundFile | None], variants: Sequence[str] = ()) -> None: ...

class WorkerPool:
    def __init__(self, threads: int) -> None: ...

    def submit(self, fn: Callable[..., object], /, *args: object) -> None: ...

    def load(self) -> tuple[int, int, int, float, int]:
        """
        Its threads, those that are at a job, the jobs that wait for one, the seconds that the oldest of them has waited for, and how many got a thread since the start.
        """

    def stop(self) -> None: ...

class DisconnectHook:
    """
    Calls `callback(exchange)` on the bridge's loop when the client of an exchange went away before its response was handed over (Server(on_disconnect=...)). The callback must not refer to the server: Python's garbage collector can't see through this.
    """

    def __init__(self, bridge: Bridge, callback: Callable[[Exchange], object]) -> None: ...

class Server:
    def __init__(self, engine: Engine, config: ServerConfig, handler: Callable[[Exchange], object], bridge: Bridge | None, workers: int = 0, on_disconnect: DisconnectHook | None = None, on_accept_failure: Callable[[int, int], object] | None = None, failure_bridge: Bridge | None = None) -> None:
        """
        With `on_disconnect` (and a bridge), every exchange is watched from its dispatch on. `on_accept_failure(errno, count)` hears of connections that could not be accepted, at most once a minute, on the loop of `failure_bridge` (by default `bridge`; one of them is needed): `count` is how many there were since it was called last.
        """

    def listen(self, addresses: Sequence[str], port: int, tls: TlsContext | None, reuse_port: bool = False, backlog: int = 1024, http3: bool = False, quic_tls: TlsContext | None = None, ipv6_only: bool = False, udp_sockets: Sequence[int] = ()) -> tuple[int, list[str]]:
        """
        Returns the port and the addresses the machine doesn't have. `udp_sockets`, for `http3`: per address the descriptor of a UDP socket that is bound to it already, of which a duplicate is used, or -1.
        """

    def start(self) -> None: ...

    def set_tls(self, contexts: Sequence[tuple[TlsContext | None, TlsContext | None]], adopted: Sequence[tuple[int, TlsContext | None]] = ()) -> None:
        """
        New TLS contexts for new connections, all or nothing: one pair (TCP, QUIC) per listen() call, and those of adopted listeners by their id.
        """

    def stop(self, grace: float, bridge: Bridge, future: asyncio.Future[None]) -> None: ...

    def stop_sync(self, grace: float) -> None: ...

    @property
    def connection_count(self) -> int: ...

    def load(self) -> tuple[int, int, int, int, int, int, int]:
        """
        What it is doing now: connections that it serves, those that count against max_connections (0 without that limit), open WebSockets; and of its engine the I/O threads that serve, how often one was added and how often one was taken away; and how often it could not accept a connection.
        """

    @property
    def websockets(self) -> WebSocketLimit:
        """Counts the open WebSockets, also without a limit."""

    @property
    def workers(self) -> WorkerPool | None:
        """The threads that run the handler; ``None`` with a bridge."""

    def listen_unix(self, path: str, mode: int = 384, group: int | None = None, backlog: int = 1024, listener: object | None = None) -> int:
        """
        Listen on a Unix domain socket, also on a running server. `listener` is Exchange.listener of its requests, from the first one on. Returns the id for close_unix_sync().
        """

    def close_unix_sync(self, listener: int, grace: float) -> bool:
        """
        Close one Unix listener and wait until its connections are gone (force-closed after `grace` seconds). False: no such listener.
        """

    def open_adopted(self, tls: TlsContext | None, listener: object | None = None) -> int:
        """
        Open a listener without a socket, for adopt(), also on a running server. `tls`: the server ends TLS on its connections. `listener` is Exchange.listener of its requests. Returns the id for adopt() and close_adopted_sync().
        """

    def adopt(self, listener: int, sock: socket.socket, address: str) -> bool:
        """
        Serve the connected stream socket `sock` as a connection of the adopted listener whose peer is `address`, an IP address. True: the server owns the descriptor and `sock` is detached. False: no such listener; `sock` is untouched, as it is when this raises (ValueError for the address).
        """

    def stream_loop(self, bridge: Bridge, call_soon: Callable[..., object], call_later: Callable[..., object], call_soon_threadsafe: Callable[..., object]) -> StreamLoop:
        """
        On the thread of a running event loop: that loop as an I/O thread of the server's engine, on which adopt_loop_stream() serves connections. `bridge`: the loop's.
        """

    def adopt_loop_stream(self, listener: int, address: str, loop: StreamLoop, write: Callable[[bytes], object], pause_reading: Callable[[], object], resume_reading: Callable[[], object], close: Callable[[], object], abort: Callable[[], object]) -> LoopStream | bool | None:
        """
        A connection of an adopted listener without a socket, served on the thread of `loop`: feed the result; the callables (an asyncio transport's methods) get its output. False: no such listener. None: a connection limit refused it.
        """

    def adopt_blocking_stream(self, listener: int, address: str) -> BlockingStream | bool | None:
        """
        A connection of an adopted listener without a socket, served on an I/O thread: read() and write() the result. False: no such listener. None: a connection limit refused it.
        """

    def connector_host(self, listener: int) -> object:
        """
        A capsule named 'wirehawk.connector.v1' for a connector plugin to attach to the adopted listener: a wh_connector_ref of wirehawk/connector.h.
        """

    def close_adopted_sync(self, listener: int, grace: float) -> bool:
        """
        Close one adopted listener and wait until its connections are gone (force-closed after `grace` seconds). False: no such listener.
        """

class Exchange:
    @property
    def method(self) -> str: ...

    @property
    def target(self) -> str: ...

    @property
    def scheme(self) -> str: ...

    @property
    def authority(self) -> str: ...

    @property
    def protocol(self) -> str: ...

    @property
    def version(self) -> str: ...

    @property
    def keep_alive(self) -> bool: ...

    @property
    def upgrade(self) -> bool: ...

    @property
    def content_length(self) -> int: ...

    @property
    def headers(self, /) -> list[tuple[str, str]]: ...

    @property
    def raw_headers(self, /) -> list[tuple[bytes, bytes]]:
        """
        The headers as bytes, with their names in lower case. A new list each time.
        """

    def cgi_variables(self, into: dict[str, Any], prefix: int, scheme: str, headers: Iterable[tuple[str | bytes, str | bytes]] | None = None) -> bool:
        """
        Add the CGI/1.1 variables of the request to `into`, with the bytes of their values as Latin-1. PATH_INFO is the path without its first `prefix` characters. `headers`: those to use in place of the request's. Returns whether the request has a body. Left out are names with '_', Proxy and Transfer-Encoding.
        """

    @property
    def has_forwarding_headers(self) -> bool:
        """
        Whether there is a field that only a trusted proxy may send. Makes no list of the headers.
        """

    @property
    def empty_stream(self) -> bool: ...

    @property
    def body_touched(self) -> bool:
        """Whether anything read (part of) the body."""

    @property
    def body_complete(self) -> bool: ...

    @property
    def has_inline_body(self) -> bool: ...

    def take_body(self) -> bytes: ...

    @property
    def max_body_size(self) -> int: ...

    def set_max_body_size(self, size: int) -> bool:
        """
        Change the body cap (0 = unlimited); False once the body was taken or read.
        """

    @property
    def body_read_timeout(self) -> float: ...

    def set_body_read_timeout(self, seconds: float) -> None: ...

    @property
    def body_total_timeout(self) -> float: ...

    def set_body_total_timeout(self, seconds: float) -> None:
        """Limit for the time that the body takes to arrive (0 = unlimited)."""

    def set_write_timeout(self, seconds: float) -> None:
        """For a response that brings no write timeout of its own."""

    @property
    def remote(self, /) -> tuple[str, int]: ...

    @property
    def local(self, /) -> tuple[str, int]:
        """
        Where the connection arrived; ('', 0) if its listener is no IP listener.
        """

    @property
    def listener(self, /) -> object | None:
        """
        None: an IP listener; otherwise the `listener` given to Server.listen_unix(), and `remote` is ('::', 0). The exchange keeps the object alive.
        """

    @property
    def tls(self, /) -> TlsInfo | None: ...

    @property
    def disconnected(self) -> bool:
        """
        Whether the client went away before the response was handed over completely (or a WebSocket accepted, or the exchange aborted). Unless the server watches every exchange, the first read starts watching and answers False.
        """

    @property
    def loss(self) -> str:
        """
        Why, once `disconnected` is true: 'client disconnected', 'response write timeout' (the client took none of the response for its write timeout), 'listener stopped' (the server closed the connection), 'ended by the application' (end()) or 'connection closed' (nothing says who ended it). Empty until then.
        """

    def wait_disconnected(self, bridge: Bridge, future: asyncio.Future[bool]) -> None:
        """
        The future: True once `disconnected` is, False once it can't become True any more.
        """

    def wait_disconnected_sync(self, timeout: float | None = None) -> bool:
        """
        Blocks as long as the future of `wait_disconnected` would be pending, or for `timeout` seconds: False then.
        """

    @property
    def response_claimed(self) -> bool:
        """
        A response (or WebSocket) was accepted for sending. One with an invalid head never is.
        """

    def respond(self, status: int, headers: Iterable[tuple[str | bytes, str | bytes]], body: Content | Buffer | str | None, bridge: Bridge | None = None, on_head: Callable[[bool], None] | None = None, write_timeout: float | None = None) -> bool: ...

    def respond_head(self, head: ResponseHead, body: Buffer | str) -> bool:
        """respond() with a head made before."""

    def start_response(self, status: int, headers: Iterable[tuple[str | bytes, str | bytes]], bridge: Bridge, future: asyncio.Future[None] | None, write_timeout: float | None = None) -> bool: ...

    def start_response_sync(self, status: int, headers: Iterable[tuple[str | bytes, str | bytes]], write_timeout: float | None = None) -> bool: ...

    def write(self, data: Buffer | str, bridge: Bridge, future: asyncio.Future[None] | None) -> None: ...

    def write_sync(self, data: Buffer | str) -> None: ...

    def write_ahead(self, data: Buffer | str) -> bool:
        """
        Hand over a chunk without waiting until it is written. False: it was not taken, because too much is under way, an earlier chunk failed or the exchange was aborted; use write(), which reports that.
        """

    def respond_file(self, status: int, headers: Iterable[tuple[str | bytes, str | bytes]], file: FileRange, bridge: Bridge, future: asyncio.Future[None], write_timeout: float | None = None) -> bool: ...

    def respond_file_sync(self, status: int, headers: Iterable[tuple[str | bytes, str | bytes]], file: FileRange, write_timeout: float | None = None) -> bool: ...

    def relay(self, status: int, headers: Iterable[tuple[str | bytes, str | bytes]], body: ResponseStream, bridge: Bridge, future: asyncio.Future[bool], write_timeout: float | None = None) -> bool:
        """
        Send a client response's body as this response. The future: False if the peer went away; an error if the upstream's body broke off (the exchange is then aborted).
        """

    def relay_sync(self, status: int, headers: Iterable[tuple[str | bytes, str | bytes]], body: ResponseStream, write_timeout: float | None = None) -> bool | None:
        """Blocking :meth:`relay`; ``None``: the response was already started."""

    def finish(self, trailers: Iterable[tuple[str | bytes, str | bytes]] | None, bridge: Bridge, future: asyncio.Future[None] | None) -> None: ...

    def finish_sync(self, trailers: Iterable[tuple[str | bytes, str | bytes]] | None) -> None: ...

    def read(self, bridge: Bridge, future: asyncio.Future[bytes]) -> None: ...

    def collect(self, bridge: Bridge, future: asyncio.Future[None]) -> None:
        """
        Receive the rest of the body, then settle the future: the body is complete (``body_complete``), or the next read raises why it isn't.
        """

    def collect_sync(self) -> None:
        """Blocking :meth:`collect`."""

    def collect_then(self, workers: WorkerPool, then: Callable[[Exchange], object]) -> None:
        """
        As :meth:`collect`, then call ``then(exchange)`` on a thread of ``workers``.
        """

    def read_sync(self) -> bytes: ...

    def reserve_websocket(self, limit: WebSocketLimit) -> bool:
        """
        Take a place for the WebSocket that the request asks for, before anything else of it runs. False: none is free. Any other response, abort() and the end of the session give it back.
        """

    def accept_websocket(self, headers: Iterable[tuple[str | bytes, str | bytes]], options: WsOptions, bridge: Bridge, future: asyncio.Future[WebSocket]) -> None: ...

    def accept_websocket_sync(self, headers: Iterable[tuple[str | bytes, str | bytes]], options: WsOptions) -> WebSocket: ...

    def abort(self, connection: bool = False) -> None: ...

    def end(self) -> None:
        """
        Drop the exchange from outside of its handler, for which the client is gone then. Never blocks.
        """

UNIX_PATH_MAX: int

class Upload:
    def __init__(self) -> None: ...

    def set_iterator(self, it: Iterator[bytes]) -> None: ...

    def wait(self, bridge: Bridge, future: asyncio.Future[bool]) -> None: ...

    def feed(self, arg: bytes, /) -> None: ...

class ForwardBody:
    """A server request's body as the body of a client request."""

    def __init__(self, exchange: Exchange, body: bytes | None = None) -> None:
        """
        `body`: the complete body if the application has read it, None if it is still with the exchange.
        """

    @property
    def failure(self, /) -> Exception | None:
        """
        Why the server's side ended the request (its client went away, the body is too large, ...), if it did.
        """

class RequestOptions:
    def __init__(self) -> None: ...

    def copy(self) -> RequestOptions:
        """A copy with every field."""

    @property
    def connect_timeout(self) -> float: ...

    @connect_timeout.setter
    def connect_timeout(self, arg: float, /) -> None: ...

    @property
    def read_timeout(self) -> float: ...

    @read_timeout.setter
    def read_timeout(self, arg: float, /) -> None: ...

    @property
    def write_timeout(self) -> float: ...

    @write_timeout.setter
    def write_timeout(self, arg: float, /) -> None: ...

    @property
    def pool_timeout(self) -> float: ...

    @pool_timeout.setter
    def pool_timeout(self, arg: float, /) -> None: ...

    @property
    def total_timeout(self) -> float: ...

    @total_timeout.setter
    def total_timeout(self, arg: float, /) -> None: ...

    @property
    def stream(self) -> bool: ...

    @stream.setter
    def stream(self, arg: bool, /) -> None: ...

    @property
    def decompress(self) -> bool: ...

    @decompress.setter
    def decompress(self, arg: bool, /) -> None: ...

    @property
    def max_body_size(self) -> int: ...

    @max_body_size.setter
    def max_body_size(self, arg: int, /) -> None: ...

    @property
    def max_decoded_size(self) -> int: ...

    @max_decoded_size.setter
    def max_decoded_size(self, arg: int, /) -> None: ...

    @property
    def version(self) -> int: ...

    @version.setter
    def version(self, arg: int, /) -> None: ...

    @property
    def fresh_connection(self) -> bool: ...

    @fresh_connection.setter
    def fresh_connection(self, arg: bool, /) -> None: ...

class ProxyOptions:
    def __init__(self) -> None: ...

    @property
    def scheme(self) -> str: ...

    @scheme.setter
    def scheme(self, arg: str, /) -> None: ...

    @property
    def host(self) -> str: ...

    @host.setter
    def host(self, arg: str, /) -> None: ...

    @property
    def port(self) -> int: ...

    @port.setter
    def port(self, arg: int, /) -> None: ...

    @property
    def authorization(self) -> str: ...

    @authorization.setter
    def authorization(self, arg: str, /) -> None: ...

    @property
    def username(self) -> str: ...

    @username.setter
    def username(self, arg: str, /) -> None: ...

    @property
    def password(self) -> str: ...

    @password.setter
    def password(self, arg: str, /) -> None: ...

class ClientConnLimits:
    def __init__(self) -> None: ...

    @property
    def max_header_size(self) -> int: ...

    @max_header_size.setter
    def max_header_size(self, arg: int, /) -> None: ...

    @property
    def max_headers(self) -> int: ...

    @max_headers.setter
    def max_headers(self, arg: int, /) -> None: ...

    @property
    def h2_initial_window_size(self) -> int: ...

    @h2_initial_window_size.setter
    def h2_initial_window_size(self, arg: int, /) -> None: ...

    @property
    def h2_connection_window_size(self) -> int: ...

    @h2_connection_window_size.setter
    def h2_connection_window_size(self, arg: int, /) -> None: ...

    @property
    def h2_max_header_list_size(self) -> int: ...

    @h2_max_header_list_size.setter
    def h2_max_header_list_size(self, arg: int, /) -> None: ...

    @property
    def h3_initial_max_data(self) -> int: ...

    @h3_initial_max_data.setter
    def h3_initial_max_data(self, arg: int, /) -> None: ...

    @property
    def h3_initial_max_stream_data(self) -> int: ...

    @h3_initial_max_stream_data.setter
    def h3_initial_max_stream_data(self, arg: int, /) -> None: ...

    @property
    def h3_idle_timeout(self) -> float: ...

    @h3_idle_timeout.setter
    def h3_idle_timeout(self, arg: float, /) -> None: ...

class DnsOptions:
    def __init__(self) -> None: ...

    @property
    def enabled(self) -> bool: ...

    @enabled.setter
    def enabled(self, arg: bool, /) -> None: ...

    @property
    def nameservers(self) -> list[str]: ...

    @nameservers.setter
    def nameservers(self, arg: Sequence[str], /) -> None: ...

    @property
    def timeout_ms(self) -> int: ...

    @timeout_ms.setter
    def timeout_ms(self, arg: int, /) -> None: ...

    @property
    def tries(self) -> int: ...

    @tries.setter
    def tries(self, arg: int, /) -> None: ...

    @property
    def rotate(self) -> bool: ...

    @rotate.setter
    def rotate(self, arg: bool, /) -> None: ...

class WebSocketLimit:
    def __init__(self, max: int) -> None: ...

    @property
    def open(self) -> int: ...

    @property
    def sessions(self) -> int:
        """Of a server: those in their handshake left out."""

class PoolOptions:
    def __init__(self) -> None: ...

    @property
    def tls(self, /) -> TlsContext | None: ...

    @tls.setter
    def tls(self, value: TlsContext | None, /) -> None: ...

    @property
    def tls_h1(self, /) -> TlsContext | None: ...

    @tls_h1.setter
    def tls_h1(self, value: TlsContext | None, /) -> None: ...

    @property
    def quic_tls(self, /) -> TlsContext | None: ...

    @quic_tls.setter
    def quic_tls(self, value: TlsContext | None, /) -> None: ...

    @property
    def max_connections(self) -> int: ...

    @max_connections.setter
    def max_connections(self, arg: int, /) -> None: ...

    @property
    def max_connections_per_host(self) -> int: ...

    @max_connections_per_host.setter
    def max_connections_per_host(self, arg: int, /) -> None: ...

    @property
    def websocket_limit(self, /) -> WebSocketLimit | None: ...

    @websocket_limit.setter
    def websocket_limit(self, value: WebSocketLimit | None, /) -> None: ...

    @property
    def keepalive_expiry(self) -> float: ...

    @keepalive_expiry.setter
    def keepalive_expiry(self, arg: float, /) -> None: ...

    @property
    def force_close(self) -> bool: ...

    @force_close.setter
    def force_close(self, arg: bool, /) -> None: ...

    @property
    def http1(self) -> bool: ...

    @http1.setter
    def http1(self, arg: bool, /) -> None: ...

    @property
    def http2(self) -> bool: ...

    @http2.setter
    def http2(self, arg: bool, /) -> None: ...

    @property
    def http3(self) -> bool: ...

    @http3.setter
    def http3(self, arg: bool, /) -> None: ...

    @property
    def happy_eyeballs_delay(self) -> float: ...

    @happy_eyeballs_delay.setter
    def happy_eyeballs_delay(self, arg: float, /) -> None: ...

    @property
    def local_address(self) -> str: ...

    @local_address.setter
    def local_address(self, arg: str, /) -> None: ...

    @property
    def unix_path(self) -> str: ...

    @unix_path.setter
    def unix_path(self, arg: str, /) -> None: ...

    @property
    def proxy(self) -> ProxyOptions: ...

    @proxy.setter
    def proxy(self, arg: ProxyOptions, /) -> None: ...

    @property
    def limits(self) -> ClientConnLimits: ...

    @limits.setter
    def limits(self, arg: ClientConnLimits, /) -> None: ...

    @property
    def dns(self) -> DnsOptions: ...

    @dns.setter
    def dns(self, arg: DnsOptions, /) -> None: ...

class ResponseStream:
    def read(self, bridge: Bridge, future: asyncio.Future[bytes]) -> None: ...

    def read_sync(self) -> bytes: ...

    def cancel(self) -> None: ...

class RequestHandle:
    def cancel(self) -> None:
        """Abandon the request or WebSocket connect (idempotent; any thread)."""

    def discard(self) -> None:
        """
        cancel(), and nobody takes the WebSocket: if it is open by now, it ends.
        """

class Response:
    @property
    def status(self) -> int: ...

    @property
    def reason(self) -> str: ...

    @property
    def version(self) -> str: ...

    @property
    def headers(self, /) -> list[tuple[str, str]]: ...

    def has_header(self, name: str) -> bool: ...

    def take_body(self) -> bytes: ...

    @property
    def stream(self, /) -> ResponseStream | None: ...

    @property
    def remote(self, /) -> tuple[str, int]: ...

    @property
    def tls(self, /) -> TlsInfo | None: ...

class Pool:
    @staticmethod
    def create(engine: Engine, options: PoolOptions) -> Pool: ...

    def request(self, method: str, scheme: str, host: str, port: int, target: str, headers: Iterable[tuple[str | bytes, str | bytes]], body: Buffer | str | Upload | ForwardBody | None, options: RequestOptions, bridge: Bridge, future: asyncio.Future[Response], connect_to: Sequence[str] = ...) -> RequestHandle: ...

    def request_sync(self, method: str, scheme: str, host: str, port: int, target: str, headers: Iterable[tuple[str | bytes, str | bytes]], body: Buffer | str | Upload | ForwardBody | None, options: RequestOptions, connect_to: Sequence[str] = ...) -> Response: ...

    def websocket(self, scheme: str, host: str, port: int, target: str, headers: Iterable[tuple[str | bytes, str | bytes]], options: RequestOptions, ws_options: WsOptions, bridge: Bridge, future: asyncio.Future[tuple[WebSocket, Response, str, str]], connect_to: Sequence[str] = ..., forward: ForwardBody | None = None) -> RequestHandle:
        """
        ``forward``: cancel the handshake when the peer of its exchange goes away.
        """

    def websocket_sync(self, scheme: str, host: str, port: int, target: str, headers: Iterable[tuple[str | bytes, str | bytes]], options: RequestOptions, ws_options: WsOptions, connect_to: Sequence[str] = ..., forward: ForwardBody | None = None) -> tuple[WebSocket, Response, str, str]: ...

    def resolve(self, host: str, timeout: float, bridge: Bridge, future: asyncio.Future[tuple[list[str], int]]) -> RequestHandle:
        """
        Resolve ``host`` with the native resolver: ``(addresses, joined_age_ns)``.
        """

    def resolve_sync(self, host: str, timeout: float) -> tuple[list[str], int]:
        """Blocking :meth:`resolve`."""

    def close(self) -> None: ...

    def close_sync(self) -> None: ...

    @property
    def connection_count(self) -> int: ...

    @property
    def inflight(self) -> int: ...

    @property
    def load(self) -> int:
        """
        Requests waiting for a response, plus 8 for each response that moves much data right now.
        """

    @property
    def tight(self) -> bool:
        """
        A connection limit is reached, by requests and idle connections together.
        """

    def shortage(self, scheme: str, host: str, port: int, alone: bool = False) -> int:
        """
        A request for that origin now: 0 gets a connection that is there, 1 opens one, 2 closes an idle one for it (to another origin, or one it can't use), 3 waits for one, 4 waits and streamed responses have them all. Always 0 without limits. `alone`: it never shares a connection.
        """

    @property
    def origins(self) -> int: ...

class PoolShards:
    """The pools of a PoolGroup, one per I/O thread."""

    def __init__(self, pools: Sequence[Pool]) -> None: ...

    def pick(self, spill: int, limited: bool) -> int:
        """
        The index of the first pool if its load is below `spill`, else of the least loaded one. -1 if `limited` and a pool has reached a connection limit.
        """

    @property
    def waiting(self) -> int:
        """
        Requests that wait for a connection and belong to no pool yet. For tests.
        """

    @property
    def queue_locks(self) -> int:
        """
        How often the lock of their queue was taken: never while no limit is reached. For tests.
        """

def _urlencode(pairs: list[tuple[str, str]], /) -> str | None: ...

def _parse_form(text: str, max_fields: int, /) -> list[tuple[str, str]]: ...

def parse_url(input: str, base: str | None = None) -> tuple[str, str, int | None, str, str, str, str, str] | None:
    """
    Parse ``input`` (resolved against ``base``) as a WHATWG URL with ada.

    Returns ``(scheme, host, port, path, query, fragment, username, password)``
    as a browser's URL object holds them: scheme without ``:``, userinfo
    percent-encoded, host ASCII (IDNA UTS 46, IPv4 canonical, IPv6 in
    brackets), port ``None`` when absent or the scheme's default, query and
    fragment without ``?`` / ``#``. ``None`` when the input is not a valid URL.
    """

def scan_forwarded(headers: list[tuple[str, str]], peer: str, trusted: bytes, hops: int | None, strict: bool) -> tuple[int | bytes, int, bool, bool, list[str], list[str]]:
    """
    Read the forwarding headers in one pass.

    Returns ``(client, passed, trusted, refused, protos, hosts)``: the client's
    address (IPv4 as ``int``, IPv6 as 16 ``bytes``) and how many proxies it is
    away, whether the peer is in ``trusted``, and if so every line of
    ``X-Forwarded-Proto`` and ``X-Forwarded-Host``. ``refused``: an untrusted
    peer sent a forwarding header, or an entry of ``X-Forwarded-For`` is no
    address (``strict``: also one beyond the client). ``trusted`` has 18 bytes
    per network: IP version, prefix length, address padded with zeros.
    """

def _header_first[T](items: list[tuple[str, str]], name: str, missing: T, /) -> str | T: ...

def _header_all(items: list[tuple[str, str]], name: str, /) -> list[str]: ...

def _header_without(items: list[tuple[str, str]], name: str, /) -> list[tuple[str, str]]: ...

class ResponseHead:
    """
    A response's status and headers, checked and ready for Exchange.respond_head(). `status` is a status line as of CGI, '200 OK'. A ValueError for what can't be sent.
    """

    def __init__(self, status: str, headers: Iterable[tuple[str | bytes, str | bytes]]) -> None: ...

    @property
    def status(self) -> int: ...

    @property
    def reason(self, /) -> str | None:
        """None: the usual one of the status."""

    @property
    def length(self) -> int | None:
        """The declared Content-Length."""

    @property
    def headers(self, /) -> list[tuple[str, str]]: ...

class StartResponse:
    """The `start_response` of a WSGI request."""

    def __init__(self, call: object, exchange: object) -> None: ...

    def __call__(self, status: str, headers: Iterable[tuple[str | bytes, str | bytes]], exc_info: object = None) -> Callable[[bytes], object]: ...

    def write(self, data: bytes) -> None: ...

    @property
    def head(self) -> ResponseHead | None: ...

    @property
    def sent(self) -> bool:
        """Whether the head went out."""

    @sent.setter
    def sent(self, arg: bool, /) -> None: ...

    def end(self) -> None:
        """The request is over."""

def serve_wsgi(exchange: Exchange, app: Callable[..., Any], common: dict[str, Any], prefix: int, call: object, exchange_type: type) -> Any:
    """
    Serve a request of a WSGI application. NotImplemented: its body isn't here, nothing was done. Otherwise the result of `exchange_type(call, start_response).finish(result, chunk, chunks)`, or None if the whole response was sent here, as most are.
    """
