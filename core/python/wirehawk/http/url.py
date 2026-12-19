"""Immutable URL model used by the client (and for redirects)."""

from __future__ import annotations

import functools
import ipaddress
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from typing import TypeAlias
from urllib.parse import quote, unquote, urlencode, urljoin, urlsplit, urlunsplit

from ..exceptions import InvalidRequestError

__all__ = ["URL", "QueryParams", "encode_query"]

QueryParams: TypeAlias = (
    "Mapping[str, str | int | float | bool | None | Iterable[str | int | float]]"
    " | Iterable[tuple[str, str | int | float]] | str | None"
)

DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443, "ws": 80, "wss": 443}
_FORBIDDEN = frozenset("\r\n\t\0 ")
# Characters left unescaped in paths/queries we normalise (RFC 3986 pchar + "/?")
_SAFE_PATH = "/:@!$&'()*+,;=-._~%"
_SAFE_QUERY = "/?:@!$&'()*+,;=-._~%"


_HOST_RE = re.compile(r"[a-z0-9._~!$&'()*+,;=-]+")
#: A last label WHATWG's host parser reads as a number (decimal, ``0x`` hex, octal).
_NUMERIC_LABEL = re.compile(r"[0-9]+|0x[0-9a-f]*")

#: Characters IDNA2003 (Python's ``idna`` codec) maps differently from
#: IDNA2008/UTS 46 as browsers apply it: ß -> "ss" (browsers: xn--...),
#: final sigma -> sigma, ZWNJ/ZWJ dropped. A host containing one would reach
#: another server than in a browser, so it is refused.
_IDNA_DEVIATIONS = {"\u00df": "sharp s", "\u03c2": "final sigma", "\u200c": "ZWNJ", "\u200d": "ZWJ"}


def _encode_host(host: str) -> str:
    """The ASCII (lower-case, IDNA2003-encoded) form of ``host``.

    IP addresses are taken as they are (IPv4 only in strict dotted-quad
    decimal form: a host whose last label is numeric is refused otherwise).
    Non-ASCII names are encoded with Python's ``idna`` codec (IDNA2003; no
    extra dependency). Names containing an IDNA2003/2008 deviation character
    are refused rather than resolved differently from browsers; pass the
    ``xn--`` form for those.
    """
    if not host:
        return host
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    try:
        host.encode("ascii")
        out = host.lower()
    except UnicodeEncodeError:
        for ch, label in _IDNA_DEVIATIONS.items():
            if ch in host.lower():
                raise InvalidRequestError(
                    f"host name {host!r} contains {label} (U+{ord(ch):04X}), which IDNA2003 and IDNA2008"
                    " encode differently; use the xn-- (punycode) form of the name"
                ) from None
        try:
            out = host.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise InvalidRequestError(f"invalid host name: {host!r}") from exc
    # RFC 3986 reg-name only: no whitespace, controls or delimiters that
    # would reshape the request line / Host header.
    if not _HOST_RE.fullmatch(out):
        raise InvalidRequestError(f"invalid host name: {host!r}")
    # One trailing dot (a fully qualified name) is fine; other empty labels
    # (".a", "a..b", "a..") are not names a resolver or a cookie jar agree on.
    labels = (out[:-1] if out.endswith(".") else out).split(".")
    if "" in labels:
        raise InvalidRequestError(f"invalid host name: {host!r} (empty label)")
    if _NUMERIC_LABEL.fullmatch(labels[-1]):
        # WHATWG "ends in a number": browsers read 127.1, 0x7f.1 or 0177.0.0.1
        # as IPv4 addresses that differ from the name a resolver sees; only
        # the dotted-quad decimal form (accepted above) is allowed.
        raise InvalidRequestError(f"invalid host name: {host!r} (IPv4 addresses must be dotted-quad decimal)")
    return out


def _stringify(v: object) -> str:
    if v is True:
        return "true"
    if v is False:
        return "false"
    if v is None:
        return ""
    return str(v)


def encode_query(params: QueryParams) -> str:
    """Encode query parameters (mappings, pair lists or a raw string)."""
    if params is None:
        return ""
    if isinstance(params, str):
        # Raw query strings keep their structure (&, =, %XX) but anything that
        # is not a legal query character (space, CR, LF, ...) is escaped.
        return quote(params.lstrip("?"), safe=_SAFE_QUERY)
    pairs: list[tuple[str, str]] = []
    items = params.items() if isinstance(params, Mapping) else params
    for key, value in items:
        if isinstance(value, (list, tuple, set, frozenset)):
            pairs.extend((str(key), _stringify(v)) for v in value)
        elif value is not None:
            pairs.append((str(key), _stringify(value)))
    return urlencode(pairs)


@dataclass(frozen=True, slots=True)
class URL:
    """A parsed absolute (or relative) URL.

    ``username`` and ``password`` hold the percent-decoded userinfo.
    """

    scheme: str = ""
    host: str = ""
    port: int | None = None
    path: str = "/"
    query: str = ""
    fragment: str = ""
    username: str = ""
    password: str = ""

    @classmethod
    def parse(cls, url: str | URL) -> URL:
        if isinstance(url, URL):
            return url
        if len(url) > _CACHE_MAX_LENGTH or "@" in url:
            # Long URLs would pin memory in the cache, credentials must not linger there.
            return cls._parse(url)
        return _parse_cached(cls, url)  # type: ignore[arg-type]  # a class object is hashable; mypy checks it as an instance

    @classmethod
    def _parse(cls, url: str) -> URL:
        if any(c in _FORBIDDEN for c in url.strip()):
            raise InvalidRequestError("URL contains whitespace or control characters")
        url = url.strip()
        if "\\" in url.partition("#")[0].partition("?")[0]:
            # Browsers (WHATWG) read a backslash as "/" in http(s) URLs,
            # urlsplit does not: http://a<backslash>@b/ names host b here and a there.
            raise InvalidRequestError(f"invalid URL {url!r}: backslash in authority or path")
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError as exc:
            raise InvalidRequestError(f"invalid URL {url!r}: {exc}") from exc
        scheme = parts.scheme.lower()
        path = quote(parts.path, safe=_SAFE_PATH) if parts.path else ("/" if parts.netloc else "")
        return cls(
            scheme=scheme,
            host=_encode_host(parts.hostname or ""),
            port=port,
            path=path,
            query=quote(parts.query, safe=_SAFE_QUERY),
            fragment=parts.fragment,
            # Userinfo is stored decoded; __str__ re-encodes it.
            username=unquote(parts.username or ""),
            password=unquote(parts.password or ""),
        )

    # ------------------------------------------------------------ properties
    @property
    def is_absolute(self) -> bool:
        return bool(self.scheme and self.host)

    @property
    def effective_port(self) -> int:
        if self.port is not None:
            return self.port
        try:
            return DEFAULT_PORTS[self.scheme]
        except KeyError as exc:
            raise InvalidRequestError(f"unknown default port for scheme {self.scheme!r}") from exc

    @property
    def target(self) -> str:
        """Origin-form request target: path plus query."""
        p = self.path or "/"
        return f"{p}?{self.query}" if self.query else p

    @property
    def netloc(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        if self.port is not None and self.port != DEFAULT_PORTS.get(self.scheme):
            host = f"{host}:{self.port}"
        return host

    @property
    def origin(self) -> tuple[str, str, int]:
        return (self.scheme, self.host, self.effective_port)

    # ------------------------------------------------------------ operations
    def join(self, other: str | URL) -> URL:
        """Resolve ``other`` against this URL (RFC 3986 section 5)."""
        return URL.parse(urljoin(str(self), str(other)))

    def with_query(self, params: QueryParams, *, merge: bool = True) -> URL:
        extra = encode_query(params)
        if not extra:
            return self
        query = f"{self.query}&{extra}" if merge and self.query else extra
        return replace(self, query=query)

    def without_credentials(self) -> URL:
        if not (self.username or self.password):
            return self
        return replace(self, username="", password="")

    def without_fragment(self) -> URL:
        return replace(self, fragment="") if self.fragment else self

    def __str__(self) -> str:
        netloc = self.netloc
        if self.username:
            cred = quote(self.username, safe="")
            if self.password:
                cred += ":" + quote(self.password, safe="")
            netloc = f"{cred}@{netloc}"
        return urlunsplit((self.scheme, netloc, self.path, self.query, self.fragment))


#: URLs longer than this are parsed without the cache.
_CACHE_MAX_LENGTH = 512


@functools.lru_cache(maxsize=512)
def _parse_cached(cls: type[URL], url: str) -> URL:
    """URLs are immutable, so repeated requests to the same URL reuse one parse."""
    return cls._parse(url)
