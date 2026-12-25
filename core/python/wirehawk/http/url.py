"""Immutable URL model: WHATWG parsing (ada) for the client, its redirects and the server's ``request.url``."""

from __future__ import annotations

import functools
import ipaddress
import re
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import Literal, TypeAlias, overload
from urllib.parse import quote, unquote, urlencode

from .. import _core
from ..exceptions import InvalidRequestError, InvalidURL

__all__ = ["URL", "QueryParams", "encode_query"]

QueryParams: TypeAlias = (
    "Mapping[str, str | int | float | bool | None | Iterable[str | int | float]]"
    " | Iterable[tuple[str, str | int | float]] | str | None"
)

DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443, "ws": 80, "wss": 443}
#: WHATWG drops tab/newline anywhere and trims spaces/controls at the ends;
#: a client library refuses them instead (header injection, ambiguous input).
_FORBIDDEN = re.compile(r"[\x00-\x20\x7f]")
#: The same for strict parsing, with lone surrogates: no UTF-8, so the parser refuses them anywhere.
_FORBIDDEN_STRICT = re.compile(r"[\x00-\x20\x7f\ud800-\udfff]")
# Characters left unescaped in raw query strings we normalise (RFC 3986 query)
_SAFE_QUERY = "/?:@!$&'()*+,;=-._~%"
#: Placeholder base a relative URL is resolved against; its scheme and host are dropped again.
_RELATIVE_BASE = "http://relative.invalid/"
#: Second placeholder for a scheme-relative URL: tells an explicit ":80" (the
#: first placeholder's default port, dropped there) from no port.
_RELATIVE_BASE_TLS = "https://relative.invalid/"
_SLASHES = ("/", "\\")
#: WHATWG special schemes other than file: "\" is "/" and a host is required.
_SPECIAL = frozenset(("http", "https", "ws", "wss", "ftp"))
#: A URL's scheme (RFC 3986 / WHATWG): an input starting with one is no relative reference.
_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")
_PATH_END = re.compile(r"[?#]")
#: Host characters WHATWG allows but an RFC 3986 reg-name does not (the native
#: pool's check: wh::valid_authority); refused so URL.parse and the pool agree.
_HOST_REFUSED = re.compile(r'["`{}]')
#: Request-target characters a URL does not hold as they are: non-ASCII (bytes
#: the engine decoded as Latin-1), controls and "#" (it would start a fragment).
_TARGET_ESCAPE = re.compile(r"[^\x21-\x22\x24-\x7e]")
#: Printable ASCII except "#": left as sent in a request target.
_TARGET_SAFE = "".join(chr(c) for c in range(0x21, 0x7F) if c != 0x23)
#: Ends the authority (strict parsing; "\\" was refused before).
_AUTHORITY_END = re.compile(r"[/?#]")
#: An authority without userinfo: host (an IPv6 literal in brackets) and port.
_HOST_PORT = re.compile(r"(\[[^\]]*\]|[^:\[]*)(?::(.*))?", re.DOTALL)
#: A path segment that WHATWG reads as "." or ".." though a dot is encoded.
_ENCODED_DOTS = re.compile(r"/(?=[^/]*%)(?:\.|%2[Ee]){1,2}(?:/|\Z)")
#: Longest (escaped) input quoted in an error message.
_SHOWN_MAX = 200


#: Scheme, slashes and everything up to the input's last "@": the userinfo is
#: not shown even when an unencoded "/", "?", "#" or "\\" in a password broke the
#: parse (a later "@" in a path or query is over-redacted, fine in an error).
_USERINFO = re.compile(r"\A([A-Za-z][A-Za-z0-9+.-]*:)?([/\\]*).*@", re.DOTALL)


def _shown(url: str) -> str:
    """``url`` for an error message: userinfo redacted, escaped (repr) and capped."""
    if "@" in url:
        url = _USERINFO.sub(r"\1\2***@", url, count=1)
    shown = repr(url[: _SHOWN_MAX + 1])
    return shown if len(shown) <= _SHOWN_MAX else shown[:_SHOWN_MAX] + "..."


#: ``scheme://`` or ``//`` at the start of a URL's text ("user:pw@h" has no scheme).
_SHOWN_SCHEME = re.compile(r"(?:[A-Za-z][A-Za-z0-9+.-]*:)?//")
#: A host and an optional port, as :func:`_display_url` shows them.
_SHOWN_HOST = re.compile(r"(?:\[[0-9A-Fa-f:.]*\]|[^\s:\[\]\\%]*)(?::[0-9]*)?")


def _display_url(url: object) -> str:
    """``url`` for messages and representations: without userinfo, query and fragment. Never raises.

    Text (a configuration value) is not parsed, as it may be malformed:
    userinfo becomes ``***``, and so does whatever could be a part of it or of
    the query. The path is shown.
    """
    if isinstance(url, URL):
        return str(replace(url, username="", password="", query="", fragment=""))
    if not isinstance(url, str):
        return f"<{type(url).__name__}>"
    match = _SHOWN_SCHEME.match(url)
    scheme = match[0] if match else ""
    rest = url[len(scheme) :]
    end = _PATH_END.search(rest)
    if end is not None:
        if "@" in rest[end.start() :]:
            return f"{scheme}***"  # an unencoded "?" or "#" in a password, or "@" in the query
        rest = rest[: end.start()]
    _, at, rest = rest.rpartition("@")
    host, slash, path = rest.partition("/")
    if not _SHOWN_HOST.fullmatch(host):
        return f"{scheme}***"  # "user:pw" without a host, for example
    return f"{scheme}{'***@' if at else ''}{host}{slash}{path}"


def _same_authority(authority: str, origin: URL) -> bool:
    """Whether ``authority`` names exactly ``origin``'s host and port as written.

    Host names must already be canonical (lower case aside): a spelling the
    parser rewrites (``%65vil``, ``0x7f.1``, IDNA) names another host than the
    peer wrote. IPv6 literals compare by value and ports as numbers, since
    ``[::ffff:1.2.3.4]`` or ``h:080`` name the same endpoint.
    """
    if not authority.isascii():
        return False
    given = authority.lower()
    if given.startswith("["):
        end = given.find("]")
        if end < 0 or ":" not in origin.host:
            return False
        try:
            same_host = ipaddress.IPv6Address(given[1:end]) == ipaddress.IPv6Address(origin.host)
        except ValueError:
            return False
        rest = given[end + 1 :]
    else:
        name, colon, port = given.partition(":")
        same_host = name == origin.host
        rest = colon + port
    if rest in ("", ":"):
        return same_host
    return same_host and rest[0] == ":" and rest[1:].isdigit() and int(rest[1:]) == origin.effective_port


def _base_dependent(url: str, scheme: str) -> bool:
    """Whether absolute ``url`` (with ``scheme``) resolves differently against a base of the same scheme.

    WHATWG reads ``https:x``, ``https:/x`` or ``https:?q`` against an https base
    as relative references; with two slashes (``/`` or ``\\``) after the
    scheme the authority always follows. A non-special scheme is absolute.
    """
    if scheme == "file":
        return True
    if scheme not in _SPECIAL:
        return False
    n = len(scheme) + 1
    return not (url[n : n + 1] in _SLASHES and url[n + 1 : n + 2] in _SLASHES)


def _escape_target(part: str) -> str:
    """A request target's path or query as sent, with the bytes a URL does not hold percent-encoded."""
    if not _TARGET_ESCAPE.search(part):
        return part
    try:
        raw = part.encode("latin-1")  # the bytes on the wire
    except UnicodeEncodeError as exc:
        raise InvalidRequestError(f"invalid request target: {_shown(part)}") from exc
    return quote(raw, safe=_TARGET_SAFE)


def _check(url: str) -> None:
    if _FORBIDDEN.search(url):
        raise InvalidURL("URL contains whitespace or control characters")


def _refused(url: str, error: str) -> InvalidURL:
    return InvalidURL(f"invalid URL ({error}): {_shown(url)}", error=error)


def _check_strict(url: str) -> tuple[str, str]:
    """Refuse text whose destination the WHATWG parser would repair; returns the host and path as written.

    What is left has one reading: ``scheme://host[:port]`` followed by a path,
    query and fragment. The caller compares the host with the parser's
    (:func:`_same_host`), then checks the path's dot segments.
    """
    if _FORBIDDEN_STRICT.search(url):
        raise _refused(url, "invalid-URL-unit")
    match = _SCHEME.match(url)
    if match is None:
        raise _refused(url, "missing-scheme-non-relative-URL")
    if match[0][:-1].lower() not in DEFAULT_PORTS:
        raise _refused(url, "unsupported-scheme")
    rest = url[match.end() :]
    if "\\" in _PATH_END.split(rest, 1)[0]:
        raise _refused(url, "invalid-reverse-solidus")
    if rest[:2] != "//" or rest[2:3] == "/":
        raise _refused(url, "special-scheme-missing-following-solidus")
    end = _AUTHORITY_END.search(rest, 2)
    authority, tail = (rest[2:], "") if end is None else (rest[2 : end.start()], rest[end.start() :])
    if "@" in authority:
        raise _refused(url, "invalid-credentials")
    host_port = _HOST_PORT.fullmatch(authority)
    if host_port is None:  # "[::1", "[::1]x"
        raise _refused(url, "host-invalid")
    host, port = host_port[1], host_port[2]
    if not host:
        raise _refused(url, "host-missing")
    if port is not None:
        if port and not (port.isascii() and port.isdigit()):
            raise _refused(url, "port-invalid")
        digits = port.lstrip("0")
        if len(digits) > 5 or int(digits or "0") > 65535:
            raise _refused(url, "port-out-of-range")
        if not port or (port[0] == "0" and port != "0"):
            raise _refused(url, "port-not-canonical")
    return host, _PATH_END.split(tail, 1)[0]


def _same_host(written: str, host: str) -> bool:
    """Whether the parser's ``host`` is the host ``written`` in a URL, letter case and Unicode form (NFC) aside.

    Not when the parser had to map it: percent-encoded characters, IPv4 other
    than four decimal numbers, characters IDNA drops or replaces (soft
    hyphens, full-width letters, ideographic full stops). An IPv6 literal is
    the same address however it is written.
    """
    if written[0] == "[":
        return True  # brackets hold an IPv6 address, or the parser refused them
    given, parsed = written.split("."), host.split(".")
    return len(given) == len(parsed) and all(map(_same_label, given, parsed))


def _same_label(given: str, parsed: str) -> bool:
    if given.isascii():  # before lower(): it makes the Kelvin sign a "k"
        return given.lower() == parsed
    if not parsed.startswith("xn--"):
        return False
    # Letter by letter: str.lower() makes a capital sigma at the end "\u03c2", IDNA "\u03c3".
    lower = "".join(c.lower() for c in given)
    return unicodedata.normalize("NFC", lower) == parsed[4:].encode("ascii").decode("punycode")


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
    return _encode_pairs(pairs)


def _encode_pairs(pairs: list[tuple[str, str]]) -> str:
    """Leave str subclasses with custom conversion or encoding to urllib."""
    encoded = _core._urlencode(pairs)
    return urlencode(pairs) if encoded is None else encoded


@dataclass(frozen=True, slots=True)
class URL:
    """A parsed absolute (or relative) URL.

    Parsing follows the WHATWG URL Standard (the ada parser), so a URL names
    the same host, port and path as in a browser: backslashes in http(s)
    URLs read as ``/``, IPv4 addresses are canonical (``127.1`` ->
    ``127.0.0.1``), host names are lower-case ASCII after IDNA (UTS 46, as
    browsers apply it), dot segments are resolved and path, query and
    fragment are percent-encoded. Whitespace and control characters are
    refused rather than stripped.

    ``host`` holds an IPv6 address without brackets (``netloc`` adds them).
    ``port`` is ``None`` when absent or the scheme's default. ``username``
    and ``password`` hold the percent-decoded userinfo.
    """

    scheme: str = ""
    host: str = ""
    port: int | None = None
    path: str = "/"
    query: str = ""
    fragment: str = ""
    username: str = field(default="", repr=False)  # often a token: compared, never shown
    password: str = field(default="", repr=False)  # compared, never shown
    #: The text a reference was parsed from when its resolution depends on the
    #: base ("../x", "//h:80/x", "https:x"): join() resolves that text, as it
    #: would the string. Not compared and not part of the public API; it shows
    #: in dataclasses.asdict()/astuple() and may hold userinfo, so redact
    #: those as you would str(url). Only a URL straight from URL.parse()
    #: carries it: a derived URL (replace, with_query, ...) joins as str().
    _ref: str = field(default="", init=False, repr=False, compare=False)

    @overload
    @classmethod
    def parse(cls, url: str | URL, *, strict: Literal[False] = ...) -> URL: ...
    @overload
    @classmethod
    def parse(cls, url: str, *, strict: bool) -> URL: ...
    @classmethod
    def parse(cls, url: str | URL, *, strict: bool = False) -> URL:
        """Parse ``url`` (a :class:`URL` is returned as it is).

        ``strict=True`` is for text that is vetted before a client requests
        it (SSRF guards, peer URLs). It returns the same URL as without
        ``strict``, or raises :class:`~wirehawk.exceptions.InvalidURL` where
        the text leaves room for another destination or path: the parser
        would repair it, or other parsers read it differently.
        ``InvalidURL.error`` is the WHATWG validation error:

        * ``invalid-reverse-solidus``: a backslash read as ``/`` (one in the
          query or fragment is accepted);
        * ``special-scheme-missing-following-solidus``: not exactly two
          slashes after the scheme;
        * ``invalid-credentials``: userinfo, also an empty one (``http://@h/``);
        * ``host-missing``, ``port-invalid``, ``port-out-of-range``;
        * ``missing-scheme-non-relative-URL``: a relative reference;
        * ``invalid-URL-unit``: whitespace, ASCII control characters and
          lone surrogates;

        or, where the standard has no error (or the parser does not name it):

        * ``unsupported-scheme``: not http, https, ws or wss;
        * ``percent-encoded-dot-segment``: ``%2e%2e`` and the like;
        * ``port-not-canonical``: leading zeros, or ``:`` without a port;
        * ``host-invalid``: refused by the parser;
        * ``host-not-canonical``: a host the parser maps to another one
          (``%65x.com``, ``127.1``, ``0x7f.0.0.1``, full-width letters).

        Letter case of scheme and host, IDNA, a default port, the notation of
        an IPv6 address and plain dot segments (``/a/../b``) are normalised
        as usual. Characters after the host are taken as a browser takes
        them, also those the standard calls invalid: ``<`` or a non-ASCII
        character is percent-encoded, ``[]``, ``|`` or a stray ``%`` stays as
        it is. Vet the returned URL and pass it, not the text, to the client.
        A :class:`URL` raises :class:`TypeError` with ``strict=True``: it no
        longer tells what was repaired.
        """
        if strict:
            if not isinstance(url, str):
                raise TypeError(f"strict parsing needs the URL's text (str), not {type(url).__name__}")
            return cls._parse_strict(url)
        if isinstance(url, URL):
            return url
        if len(url) > _CACHE_MAX_LENGTH or "@" in url:
            # Long URLs would pin memory in the cache, credentials must not linger there.
            return cls._parse(url)
        return _parse_cached(cls, url)  # type: ignore[arg-type]  # a class object is hashable; mypy checks it as an instance

    @classmethod
    def _parse_strict(cls, url: str) -> URL:
        host, path = _check_strict(url)
        try:
            parsed = cls._parse(url)  # not cached: typically a peer's text
        except InvalidURL as exc:
            # Scheme and port were checked, and no path, query or fragment fails to parse: it is the host.
            raise _refused(url, "host-invalid") from exc
        if not _same_host(host, parsed.host):
            raise _refused(url, "host-not-canonical")
        if _ENCODED_DOTS.search(path):
            raise _refused(url, "percent-encoded-dot-segment")
        return parsed

    @classmethod
    def _parse(cls, url: str) -> URL:
        """Parse ``url`` without the cache (peer-controlled input, credentials)."""
        _check(url)
        parts = _core.parse_url(url)
        if parts is not None:
            parsed = cls._from_parts(parts)
            if _base_dependent(url, parsed.scheme):
                object.__setattr__(parsed, "_ref", url)
            return parsed
        # Not an absolute URL: a relative reference (base_url joins it later),
        # parsed with WHATWG rules against a placeholder base that is dropped again.
        # A scheme that did not parse ("http:", "http:?q") is no reference: the
        # placeholder's own scheme would make it one.
        parts = None if _SCHEME.match(url) else _core.parse_url(url, _RELATIVE_BASE)
        if parts is None:
            raise InvalidURL(f"invalid URL: {_shown(url)}")
        if url[:1] in _SLASHES and url[1:2] in _SLASHES:
            # Scheme-relative ("//host/path"): keeps its host, has no scheme.
            port = parts[2]
            if port is None:  # no port, or the placeholder's default 80
                tls = _core.parse_url(url, _RELATIVE_BASE_TLS)
                port = tls[2] if tls is not None else None
            parsed = cls._from_parts(("", parts[1], port, *parts[3:]))
        else:
            _, _, _, path, query, fragment, _, _ = parts
            if url[:1] not in _SLASHES:
                # Path-relative ("users/1", "../x", "?q=1"): the path is kept as
                # written, as its dot segments depend on the base it is joined to.
                path = _PATH_END.split(url, 1)[0]
            parsed = cls(path=path, query=query, fragment=fragment)
        object.__setattr__(parsed, "_ref", url)
        return parsed

    @classmethod
    def _from_parts(cls, parts: tuple[str, str, int | None, str, str, str, str, str]) -> URL:
        """A URL from :func:`wirehawk._core.parse_url`'s components (same field order)."""
        scheme, host, port, path, query, fragment, username, password = parts
        if _HOST_REFUSED.search(host):
            # WHATWG allows these in a host name, RFC 3986 (and the connection pool) does not.
            raise InvalidURL(f"invalid host name: {_shown(host)}")
        if host[:1] == "[" or username or password:
            if host[:1] == "[":
                host = host[1:-1]  # IPv6: stored bare, netloc adds the brackets
            # Userinfo is stored decoded; __str__ re-encodes it.
            username, password = unquote(username), unquote(password)
            return cls(scheme, host, port, path, query, fragment, username, password)
        return cls(*parts)  # ada refuses http(s)/ws(s) URLs without a host

    @classmethod
    def _for_request(cls, scheme: str, authority: str, target: str) -> URL:
        """The URL of a received request: host and port from ``authority`` only, path and query from ``target``.

        Both are peer-controlled. The server engine has checked ``authority``
        (no ``/``, ``\\``, ``?``, ``#`` or ``@``); it is checked again here, as
        the host must never come from the target (``//evil/x``, ``\\evil``).
        ``authority`` must already be canonical (``%65vil``, ``0x7f.1`` or ``1``
        would name another host than the peer wrote). ``target`` is the request
        target as the engine passes it: origin-form or ``*`` (its bytes decoded
        as Latin-1). Path and query are taken as sent, as routing sees them (no
        dot-segment or backslash normalisation), with non-ASCII bytes and ``#``
        percent-encoded.
        """
        if any(c in authority for c in "/\\?#@"):
            raise InvalidRequestError(f"invalid request authority: {_shown(authority)}")
        if authority:
            origin = cls._parse(f"{scheme}://{authority}/")
            if not _same_authority(authority, origin):
                raise InvalidRequestError(f"request authority is not canonical: {_shown(authority)}")
        else:
            origin = cls(scheme=scheme)
        if target == "*":  # asterisk-form (OPTIONS *): str() gives the origin, see __str__
            return replace(origin, path="*")
        if target[:1] != "/":
            # The engine answers 400 to any other form (wh::check_request), and
            # has rewritten an http(s) absolute-form target to origin-form.
            raise InvalidRequestError(f"invalid request target: {_shown(target)}")
        _check(target)
        path, sep, query = target.partition("?")
        return replace(origin, path=_escape_target(path), query=_escape_target(query) if sep else "")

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
        """Resolve ``other`` against this URL as a browser does (WHATWG; redirects use this).

        A URL parsed from text resolves as that text does (``URL.parse(s)``
        joins as ``s``), also where the text depends on the base: ``"https:x"``
        is relative against an https base, though ``URL.parse("https:x")`` on
        its own is ``https://x/``. Only a URL straight from ``URL.parse``
        does: one derived from it (``replace``, ``with_query``, ...) joins as
        its ``str()``. The result is not cached: ``other`` is typically a
        peer's ``Location``.
        """
        ref = (other._ref or str(other)) if isinstance(other, URL) else other
        _check(ref)
        parts = _core.parse_url(ref, str(self))
        if parts is None:
            raise InvalidURL(f"invalid URL: {_shown(ref)}")  # not the base: it may hold credentials
        return URL._from_parts(parts)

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
        out = f"{self.scheme}:" if self.scheme else ""
        path = self.path
        if path == "*" and self.scheme in _SPECIAL:
            # An asterisk-form request's URL (OPTIONS *): its target URI is the
            # origin with an empty path (RFC 9112 3.3), not "/*". The path of
            # any other special URL starts with "/".
            path = ""
        if self.host or self.scheme == "file":
            netloc = self.netloc
            if self.username or self.password:
                cred = quote(self.username, safe="")
                if self.password:
                    cred += ":" + quote(self.password, safe="")
                netloc = f"{cred}@{netloc}"
            out += f"//{netloc}"
            if path and path[0] != "/":
                path = "/" + path
        elif self.scheme in _SPECIAL:
            # WHATWG cannot write a special URL without a host: whatever follows
            # "http:" is read as the authority ("http:/evil/x" is host evil).
            # "/." makes it read as host "." instead of a name from the path.
            path = "/." + (path if path[:1] == "/" else "/" + path)
        elif path[:2] == "//" or (not self.scheme and path[:1] in _SLASHES and path[1:2] in _SLASHES):
            # As the WHATWG serialiser: without "/." the path would read as an
            # authority ("//evil/x"); a relative reference may later be joined
            # to an http(s) base, where "\" is "/" too.
            path = "/." + path
        out += path
        if self.query:
            out += f"?{self.query}"
        if self.fragment:
            out += f"#{self.fragment}"
        return out


#: URLs longer than this are parsed without the cache.
_CACHE_MAX_LENGTH = 512


@functools.lru_cache(maxsize=512)
def _parse_cached(cls: type[URL], url: str) -> URL:
    """URLs are immutable, so repeated requests to the same URL reuse one parse."""
    return cls._parse(url)
