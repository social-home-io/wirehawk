"""Every config dataclass field reaches the native options it configures.

For each server and client config dataclass, every field is classified as
either *native* (it is copied into a ``_core`` options struct) or
*Python-only* (used by the Python layer, with the reason). For native fields
the test checks that

* a non-default value set in Python arrives in the native struct, and
* the Python default equals the native struct's default.

A new field that is neither mapped nor listed as Python-only fails
``test_every_field_is_classified``, so config drift shows up here.
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Callable
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any

import pytest
from wirehawk import _core
from wirehawk.client import ClientConfig, Limits, Timeout
from wirehawk.client.models import Request
from wirehawk.client.sync_client import SyncClient
from wirehawk.http import URL
from wirehawk.tls import ClientAuth, TLSConfig, TLSVersion
from wirehawk.web import (
    AccessLogConfig,
    CompressionConfig,
    ExecutionConfig,
    HTTP1Config,
    HTTP2Config,
    HTTP3Config,
    ListenConfig,
    ServerConfig,
    ServerLimits,
    ServerTimeouts,
    WorkersConfig,
)
from wirehawk.websocket import WebSocketConfig

NATIVE_SRC = Path(__file__).resolve().parents[1] / "core" / "src" / "native"


def _identity(value: Any) -> Any:
    return value


def _none_as_empty(value: Any) -> Any:
    return "" if value is None else str(value)


def _none_as_zero(value: Any) -> Any:
    return 0.0 if value is None else value


def _request_options(cfg: ClientConfig) -> Any:
    client = SyncClient(cfg)
    try:
        return client._build_options(Request("GET", URL.parse("http://x/")), False)
    finally:
        client.close()


def _timeout_native(t: Timeout) -> Any:
    o = _core.RequestOptions()
    t.apply(o)
    return o


@dataclass(frozen=True)
class ConfigSpec:
    """How one config dataclass maps onto native structs."""

    cls: type[Any]
    #: config instance -> native root object
    build: Callable[[Any], Any]
    #: a native root object holding the native defaults
    native_default: Callable[[], Any]
    #: field -> dotted attribute path on the native root
    native: dict[str, str]
    #: field -> why it has no native counterpart
    python_only: dict[str, str] = field(default_factory=dict)
    #: field -> Python value -> native value
    convert: dict[str, Callable[[Any], Any]] = field(default_factory=dict)
    #: field -> non-default value to send (when the automatic one is invalid)
    values: dict[str, Any] = field(default_factory=dict)
    #: extra constructor arguments needed for a valid instance
    base: dict[str, Any] = field(default_factory=dict)
    #: field -> extra constructor arguments needed when that field is set
    requires: dict[str, dict[str, Any]] = field(default_factory=dict)


def _same(cls: type[Any], *skip: str) -> dict[str, str]:
    return {f.name: f.name for f in fields(cls) if f.name not in skip}


SPECS: list[ConfigSpec] = [
    # ----------------------------------------------------------------- server
    ConfigSpec(
        ServerLimits,
        lambda c: c.to_native(),
        _core.ServerLimits,
        _same(ServerLimits, "max_requests_per_client"),
        python_only={"max_requests_per_client": "counted by the dispatcher (test_requests_per_client.py)"},
        convert={"exempt_clients": lambda v: [str(n) for n in v]},
        values={"client_ipv6_prefix": 56, "exempt_clients": ("10.0.0.0/8",)},
    ),
    ConfigSpec(
        ServerTimeouts,
        lambda c: c.to_native(),
        _core.ServerTimeouts,
        _same(ServerTimeouts, "shutdown_grace"),
        python_only={"shutdown_grace": "drives Server.stop() / native stop(grace)"},
        convert={"body_total": lambda v: v or 0},
        values={"body_total": 45.0},
    ),
    ConfigSpec(HTTP1Config, lambda c: c.to_native(), _core.Http1Settings, _same(HTTP1Config)),
    ConfigSpec(
        HTTP2Config,
        lambda c: c.to_native(),
        _core.Http2Settings,
        _same(HTTP2Config),
        values={"max_frame_size": 32 * 1024},
    ),
    ConfigSpec(
        HTTP3Config,
        lambda c: c.to_native(False),
        _core.Http3Settings,
        _same(HTTP3Config),
        convert={"alt_svc_port": lambda v: v or 0},
        values={"alt_svc_port": 443},
    ),
    ConfigSpec(
        ServerConfig,
        lambda c: c.to_native(),
        _core.ServerConfig,
        {
            "server_header": "server_header",
            "date_header": "date_header",
            "error_headers": "error_headers",
            "allowed_hosts": "allowed_hosts",
        },
        python_only={
            "listen": "each ListenConfig becomes a native Server.listen() call",
            "limits": "nested: see ServerLimits",
            "timeouts": "nested: see ServerTimeouts",
            "http1": "nested: see HTTP1Config",
            "http2": "nested: see HTTP2Config",
            "http3": "nested: see HTTP3Config",
            "execution": "engine / worker-pool sizes and the event loop (Python side)",
            "workers": "process supervisor (Python side)",
            "compression": "response compression runs in the dispatcher",
            "access_log": "logging in the dispatcher",
            "websocket": "per-connection WsOptions at the WebSocket handshake (see WebSocketConfig)",
            "json": "Python codec",
            "file_chunk_size": "FileResponse read size",
            "kernel_tls": "ServerConfig.to_native() (native kernel_tls_min_file, test_kernel_tls.py)",
            "client_disconnect": "the dispatcher cancels; the engine gets a DisconnectHook (test_client_disconnect.py)",
            "trusted_proxies": "Request.client_ip; also added to the native exempt_clients (test_trusted_proxies.py)",
            "_trusted": "trusted_proxies, packed for _core.scan_forwarded (test_forwarded_scan.py)",
            "proxy_hops": "Request.client_ip and public_origin (test_trusted_proxies.py, test_public_origin.py)",
            "public_origin": "Request.public_origin (test_public_origin.py)",
            "https_port": "the redirect to HTTPS (test_plain_http.py)",
            "forwarded_origin": "Request.public_origin (test_public_origin.py)",
            "strict_forwarded": "checked by the dispatcher before routing (test_strict_forwarded.py)",
            "strict_paths": "checked by the dispatcher before routing",
            "report_only": "to_native() keeps allowed_hosts back; checked by the dispatcher (test_report_only.py)",
            "debug": "error pages in the dispatcher",
            "security_headers": "added to error_headers and each response head (test_security_headers.py)",
        },
        values={
            "server_header": "custom",
            "error_headers": {"X-Frame-Options": "DENY"},
            "allowed_hosts": ["app.example"],
        },
        convert={
            "error_headers": lambda v: list(v.items()) if isinstance(v, dict) else list(v),
            "allowed_hosts": lambda v: list(v or ()),
        },
    ),
    ConfigSpec(
        ListenConfig,
        lambda c: c,
        ListenConfig,
        {},
        python_only={
            "host": "resolved to the addresses of the native Server.listen() call",
            "port": "native Server.listen() argument",
            "tls": "native Server.listen() argument (ServerConfig.build_tls)",
            "http3": "native Server.listen() argument",
            "reuse_port": "native Server.listen() argument",
            "backlog": "native Server.listen() argument",
            "ipv6_only": "native Server.listen() argument",
        },
    ),
    ConfigSpec(
        ExecutionConfig,
        lambda c: c,
        ExecutionConfig,
        {},
        python_only={
            "mode": "chooses the dispatcher",
            "io_threads": "native Engine constructor argument",
            "io_scaling": "native Engine constructor argument",
            "handler_threads": "native WorkerPool / Server constructor argument",
            "file_threads": "ServerConfig.to_native() (native ServerConfig.file_threads)",
            "loop_factory": "asyncio.Runner argument",
        },
    ),
    ConfigSpec(
        WorkersConfig,
        lambda c: c,
        WorkersConfig,
        {},
        python_only={f.name: "process supervisor (Python side)" for f in fields(WorkersConfig)},
    ),
    ConfigSpec(
        CompressionConfig,
        lambda c: c,
        CompressionConfig,
        {},
        python_only={f.name: "ResponseCompressor in the dispatcher" for f in fields(CompressionConfig)},
    ),
    ConfigSpec(
        AccessLogConfig,
        lambda c: c,
        AccessLogConfig,
        {},
        python_only={f.name: "logging in the dispatcher" for f in fields(AccessLogConfig)},
    ),
    # ----------------------------------------------------------------- client
    ConfigSpec(
        Timeout,
        _timeout_native,
        _core.RequestOptions,
        {"connect": "connect_timeout", "read": "read_timeout", "write": "write_timeout", "pool": "pool_timeout"},
        python_only={
            "total": "a deadline per send(): the client sets RequestOptions.total_timeout to the time left "
            "for each exchange (tests/test_total_timeout.py)"
        },
    ),
    ConfigSpec(
        Limits,
        lambda c: (
            ClientConfig(limits=c).pool_options(None),
            _request_options(ClientConfig(limits=c, trust_env=False)),
        ),
        lambda: (_core.PoolOptions(), _core.RequestOptions()),
        {
            "max_connections": "0.max_connections",
            "max_connections_per_host": "0.max_connections_per_host",
            "keepalive_expiry": "0.keepalive_expiry",
            "keepalive": "0.force_close",
            "max_header_size": "0.limits.max_header_size",
            "max_headers": "0.limits.max_headers",
            "h2_initial_window_size": "0.limits.h2_initial_window_size",
            "h2_connection_window_size": "0.limits.h2_connection_window_size",
            "h2_max_header_list_size": "0.limits.h2_max_header_list_size",
            "h3_initial_max_data": "0.limits.h3_initial_max_data",
            "h3_initial_max_stream_data": "0.limits.h3_initial_max_stream_data",
            "h3_idle_timeout": "0.limits.h3_idle_timeout",
            "max_response_body": "1.max_body_size",
            "max_decompressed_body": "1.max_decoded_size",
        },
        python_only={
            "pool_shards": "number of native pools (PoolGroup)",
            "max_websockets": "one WebSocketLimit for all native pools of a ConnectionPool "
            "(tests/test_websocket_limit.py)",
        },
        convert={"keepalive": lambda v: not v},
    ),
    ConfigSpec(
        ClientConfig,
        lambda c: (c.pool_options(None), _request_options(c)),
        lambda: (_core.PoolOptions(), _core.RequestOptions()),
        {
            "http1": "0.http1",
            "http2": "0.http2",
            "http3": "0.http3",
            "happy_eyeballs_delay": "0.happy_eyeballs_delay",
            "local_address": "0.local_address",
            "unix_path": "0.unix_path",
            "decompress": "1.decompress",
            "http_version": "1.version",
        },
        python_only={
            "base_url": "request building",
            "headers": "request building",
            "user_agent": "request building",
            "cookie_jar": "cookie jar",
            "trust_env": "proxy selection",
            "redirects": "redirect flow",
            "retries": "connect retries",
            "json": "Python codec",
            "io_threads": "native Engine constructor argument",
            "address_filter": "Python vetting, then the per-request native pin (connect_to)",
            "resolver": "Python resolution, then the per-request native pin (connect_to)",
            "file_chunk_size": "UploadBody read size",
            "dns_cache_ttl": "per-client Python answer cache of the address vetting",
            "proxy": "nested: ProxyConfig.to_native() (see test_proxy_to_native)",
            "tls": "nested: see TLSConfig",
            "websocket": "nested: see WebSocketConfig",
            "timeout": "nested: see Timeout",
            "limits": "nested: see Limits",
        },
        convert={"local_address": _none_as_empty, "unix_path": _none_as_empty, "http_version": int},
        values={"local_address": "127.0.0.1", "unix_path": Path("/run/api.sock"), "http_version": 2},
        base={"trust_env": False},
    ),
    # ------------------------------------------------------------------ shared
    ConfigSpec(
        WebSocketConfig,
        lambda c: c.to_native(),
        _core.WsOptions,
        {
            **_same(WebSocketConfig, "compression", "compression_threshold", "allowed_origins", "require_origin"),
            "compression": "compress",
            "compression_threshold": "compress_threshold",
        },
        python_only={
            "allowed_origins": "Origin check in the server's WebSocket handshake (Python side)",
            "require_origin": "Origin check in the server's WebSocket handshake (Python side)",
        },
        convert={"write_timeout": _none_as_zero, "ping_interval": _none_as_zero},
        values={"server_max_window_bits": 12, "client_max_window_bits": 12},
    ),
    ConfigSpec(
        TLSConfig,
        lambda c: c.to_native(server=False),
        _core.TlsOptions,
        {
            "verify": "verify",
            "check_hostname": "check_hostname",
            "use_system_store": "use_system_store",
            "ca_file": "ca_file",
            "ca_path": "ca_dir",
            "ca_data": "ca_data",
            "pinned_sha256": "pins_sha256",
            "cert_file": "cert_file",
            "key_file": "key_file",
            "key_password": "key_password",
            "cert_data": "cert_data",
            "key_data": "key_data",
            "pkcs12_file": "pkcs12_file",
            "pkcs12_password": "pkcs12_password",
            "client_auth": "client_auth",
            "minimum_version": "min_version",
            "maximum_version": "max_version",
            "ciphers": "ciphers",
            "keylog_file": "keylog_file",
        },
        python_only={"pkcs12_data": "write-only native setter (set_pkcs12_data)"},
        convert={
            **{
                n: _none_as_empty
                for n in (
                    "ca_file",
                    "ca_path",
                    "ca_data",
                    "cert_file",
                    "key_file",
                    "key_password",
                    "cert_data",
                    "key_data",
                    "pkcs12_file",
                    "pkcs12_password",
                    "ciphers",
                    "keylog_file",
                )
            },
            "pinned_sha256": list,
            "client_auth": lambda v: v.value,
            "minimum_version": int,
            "maximum_version": lambda v: int(v) if v else 0,
        },
        values={
            "pinned_sha256": ("AAAA",),
            "minimum_version": TLSVersion.TLSv1_3,
            "maximum_version": TLSVersion.TLSv1_2,
            "client_auth": ClientAuth.REQUIRED,
        },
        requires={"key_file": {"cert_file": "c.pem"}},
    ),
]

#: Python and native defaults that differ on purpose (the Python default wins:
#: it is always copied over). Checked as non-strict xfails.
DEFAULT_DIFFERENCES: dict[tuple[str, str], str] = {
    ("WebSocketConfig", "compression"): "native WsOptions.compress is off until permessage-deflate is negotiated",
    # Safe Python defaults; the native structs keep 0 (= unlimited) until the
    # C++ side is aligned. Python always sets these fields explicitly.
    ("ServerLimits", "max_connections"): "Python caps connections at 10,000 per process; native default 0",
    ("Limits", "max_response_body"): "Python caps buffered bodies at 256 MiB; native default 0",
}


def _resolve(root: Any, path: str) -> Any:
    obj = root
    for part in path.split("."):
        obj = obj[int(part)] if part.isdigit() else getattr(obj, part)
    return obj


def _different(spec: ConfigSpec, name: str, default: Any) -> Any:
    if name in spec.values:
        return spec.values[name]
    if isinstance(default, bool):
        return not default
    if isinstance(default, int):
        return default * 2 + 1
    if isinstance(default, float):
        return default * 2 + 1.5
    if default is None:
        return "custom"
    if isinstance(default, str):
        return default + "-custom"
    raise AssertionError(f"{spec.cls.__name__}.{name}: add a test value to ConfigSpec.values")


def _default(cls: type[Any], name: str) -> Any:
    f = next(f for f in fields(cls) if f.name == name)
    if f.default is not dataclasses.MISSING:
        return f.default
    assert f.default_factory is not dataclasses.MISSING
    return f.default_factory()


def _cases(kind: str) -> list[Any]:
    cases = []
    for spec in SPECS:
        for name in spec.native:
            key = (spec.cls.__name__, name)
            marks: list[Any] = []
            if kind == "default" and key in DEFAULT_DIFFERENCES:
                marks.append(pytest.mark.xfail(reason=DEFAULT_DIFFERENCES[key], strict=False))
            cases.append(pytest.param(spec, name, id=f"{spec.cls.__name__}.{name}", marks=marks))
    return cases


@pytest.mark.parametrize("spec", SPECS, ids=lambda s: s.cls.__name__)
def test_every_field_is_classified(spec: ConfigSpec) -> None:
    names = {f.name for f in fields(spec.cls)}
    mapped, python_only = set(spec.native), set(spec.python_only)
    assert not mapped & python_only, f"both native and Python-only: {mapped & python_only}"
    assert names == mapped | python_only, (
        f"{spec.cls.__name__}: unclassified {sorted(names - mapped - python_only)}, "
        f"stale {sorted((mapped | python_only) - names)}"
    )


@pytest.mark.parametrize(("spec", "name"), _cases("value"))
def test_field_reaches_native(spec: ConfigSpec, name: str) -> None:
    value = _different(spec, name, _default(spec.cls, name))
    cfg = spec.cls(**{**spec.base, **spec.requires.get(name, {}), name: value})
    native = _resolve(spec.build(cfg), spec.native[name])
    assert native == spec.convert.get(name, _identity)(value)


@pytest.mark.parametrize(("spec", "name"), _cases("default"))
def test_default_matches_native_default(spec: ConfigSpec, name: str) -> None:
    python = spec.convert.get(name, _identity)(_default(spec.cls, name))
    native = _resolve(spec.native_default(), spec.native[name])
    assert python == pytest.approx(native) if isinstance(native, float) else python == native


def test_native_fields_without_python_counterpart() -> None:
    """Native knobs Python cannot set; extend the list consciously."""

    def attrs(obj: Any) -> set[str]:
        return {a for a in dir(obj) if not a.startswith("_") and not callable(getattr(obj, a))}

    mapped_h3 = set(next(s for s in SPECS if s.cls is HTTP3Config).native.values())
    limits_paths = next(s for s in SPECS if s.cls is Limits).native.values()
    mapped_conn = {p.removeprefix("0.limits.") for p in limits_paths if p.startswith("0.limits.")}
    assert attrs(_core.Http3Settings()) - mapped_h3 == {"enabled"}  # derived from the listeners (http3=True)
    assert attrs(_core.ClientConnLimits()) == mapped_conn  # every native limit is settable


def _native_reads(field_name: str) -> bool:
    """Whether some C++ source outside the declarations/bindings reads ``.field_name``."""
    pattern = re.compile(rf"[.>]{re.escape(field_name)}\b")
    for path in NATIVE_SRC.rglob("*.[ch]pp"):
        text = path.read_text(errors="replace")
        for line in text.splitlines():
            stripped = line.strip()
            if pattern.search(stripped) and not stripped.startswith("//"):
                return True
    return False


@pytest.mark.skipif(not NATIVE_SRC.is_dir(), reason="needs the C++ sources (repository checkout)")
@pytest.mark.parametrize(
    ("cls_name", "field_name"),
    [
        pytest.param(spec.cls.__name__, name, id=f"{spec.cls.__name__}.{name}")
        for spec in SPECS
        if spec.cls in (ServerLimits, ServerTimeouts, HTTP1Config, HTTP2Config, HTTP3Config)
        for name in spec.native
    ],
)
def test_native_engine_reads_server_setting(cls_name: str, field_name: str) -> None:
    # Coarse source scan: the setting is accessed as a member somewhere in the engine.
    assert _native_reads(field_name), f"{cls_name}.{field_name} is copied to the native config but never read"


@pytest.mark.parametrize("mode", ["threaded", None])
def test_the_execution_mode_must_be_a_member(mode: Any) -> None:
    """A string equals its member without being it: the server would run in the other mode."""
    with pytest.raises(TypeError, match="mode must be an ExecutionMode"):
        ExecutionConfig(mode=mode)
