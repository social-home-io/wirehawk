"""Parsing of request ``Cookie`` headers (RFC 6265 section 5.4, server side).

``http.cookies.SimpleCookie`` is not used for requests: it drops a whole
header when one pair is malformed, decodes legacy escapes, and its
treatment of control characters differs between CPython patch releases.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator

__all__ = ["iter_cookie_pairs", "parse_cookie_headers"]

# RFC 9110 token: the allowed cookie-name characters.
_TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
# Control characters (CTL) and DQUOTE never belong in a value; a pair that
# contains one is skipped, the rest of the header is kept.
_BAD_VALUE = re.compile(r'[\x00-\x1f\x7f"]')


def iter_cookie_pairs(header: str) -> Iterator[tuple[str, str]]:
    """Yield the valid ``(name, value)`` pairs of one ``Cookie`` header value."""
    for part in header.split(";"):
        name, sep, value = part.partition("=")
        if not sep:
            continue
        name = name.strip(" \t")
        value = value.strip(" \t")
        if not _TOKEN.fullmatch(name):
            continue
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        if _BAD_VALUE.search(value):
            continue
        yield name, value


def parse_cookie_headers(headers: Iterable[str]) -> dict[str, str]:
    """Merge ``Cookie`` header values; the first occurrence of a name wins."""
    jar: dict[str, str] = {}
    for header in headers:
        for name, value in iter_cookie_pairs(header):
            jar.setdefault(name, value)
    return jar
