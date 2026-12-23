"""Access log formatting: the default line, the formatter hook type and :func:`log_safe`."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import TypeAlias

# Runtime imports (no cycle: neither imports config or this module), so the
# alias is a real type and typing.get_type_hints(AccessLogConfig) resolves.
from .request import Request
from .response import StreamResponse

__all__ = ["DEFAULT_ACCESS_LOG_FORMAT", "AccessLogFormatter", "format_access_log", "log_safe"]

#: ``formatter(request, response, duration) -> line``: ``response`` is ``None``
#: for a WebSocket session or an aborted request (check ``request.aborted``). Duration is in
#: seconds; returning ``None`` skips the line. See ``AccessLogConfig.formatter``.
AccessLogFormatter: TypeAlias = Callable[[Request, StreamResponse | None, float], str | None]

#: The built-in line: ``remote "METHOD raw_path HTTP/x" status duration_ms``.
DEFAULT_ACCESS_LOG_FORMAT = '%s "%s %s %s" %d %.3fms'

#: Request-line parts are client-chosen: in log lines, quotes, backslashes and
#: non-printable characters (C0, DEL, C1, line/paragraph separators, ...) are
#: escaped so a request cannot forge log entries or terminal control sequences.
_LOG_UNSAFE = re.compile(r'["\\]|[^\x20-\x7e]')


def _escape_char(m: re.Match[str]) -> str:
    c = m.group()
    if c in '"\\':
        return "\\" + c
    if c.isprintable():  # e.g. a letter outside ASCII
        return c
    n = ord(c)
    return f"\\x{n:02x}" if n < 0x100 else f"\\u{n:04x}" if n < 0x10000 else f"\\U{n:08x}"


def log_safe(text: str) -> str:
    """``text`` with quotes, backslashes and non-printable characters escaped.

    Use it for every client-controlled value (path, headers, ...) a custom
    access log formatter writes: CR/LF and terminal escapes come out as
    ``\\x0d``, ``\\x1b``, ... so a request cannot forge log lines.
    """
    if text.isascii() and text.isprintable() and '"' not in text and "\\" not in text:
        return text  # the common case: a plain ASCII path
    return _LOG_UNSAFE.sub(_escape_char, text)


def access_log_args(
    request: Request, response: StreamResponse | None, duration: float
) -> tuple[str, tuple[object, ...]]:
    """The built-in format string and its arguments (path escaped)."""
    proxied = bool(request.app.config.trusted_proxies)
    fields = (
        str(request.client_ip) if proxied else request.remote_address.host,
        request.method,
        log_safe(request.raw_path),
        request.http_version,
    )
    if request.aborted:
        return '%s "%s %s %s" aborted %.3fms', (*fields, duration * 1000)
    status = response.status if response is not None else 101
    return DEFAULT_ACCESS_LOG_FORMAT, (*fields, status, duration * 1000)


def format_access_log(request: Request, response: StreamResponse | None, duration: float) -> str:
    """The built-in access log line, e.g. ``127.0.0.1 "GET /items/7 HTTP/1.1" 200 0.153ms``.

    The path is ``request.raw_path`` (escaped), which never includes the
    query string.

    Byte-identical to the line logged without a formatter; wrap it to
    post-process the default (e.g. redact tokens in the path).
    """
    fmt, args = access_log_args(request, response, duration)
    return fmt % args
