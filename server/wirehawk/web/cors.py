"""CORS: which web origins may read responses, and the answers to preflight requests."""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable
from dataclasses import dataclass
from ipaddress import IPv6Address
from typing import TYPE_CHECKING

from ._fields import is_token

if TYPE_CHECKING:
    from .request import Request

__all__ = ["CORSConfig"]

#: An origin as browsers serialize it: lower case, ASCII (IDNs in punycode), no path.
_ORIGIN = re.compile(
    r"(?P<scheme>[a-z][a-z0-9+.-]*)://(?:[a-z0-9._-]+|\[(?P<ipv6>[0-9a-f:]+)\])(?::(?P<port>0|[1-9][0-9]{0,4}))?"
)
_DEFAULT_PORTS = {"http": "80", "https": "443", "ws": "80", "wss": "443", "ftp": "21"}

#: What the policy decides alone: fields a handler or upstream set are dropped.
_OWNED = frozenset({"access-control-allow-origin", "access-control-allow-credentials", "access-control-expose-headers"})


def _strings(name: str, values: Collection[str]) -> tuple[str, ...]:
    if isinstance(values, (str, bytes)) or not isinstance(values, Collection):
        raise TypeError(f"{name} must be a collection of strings, got {values!r}")
    for value in values:
        if not isinstance(value, str):
            raise TypeError(f"{name}: expected a string, got {value!r}")
    return tuple(values)


def _tokens(name: str, values: Collection[str]) -> tuple[str, ...]:
    values = _strings(name, values)
    for value in values:
        if value == "*":
            raise ValueError(f"{name}: list the names, '*' is only supported in allowed_origins")
        if not is_token(value):
            raise ValueError(f"{name}: invalid name {value!r}")
    return values


def _check_origin(origin: str) -> None:
    m = _ORIGIN.fullmatch(origin)
    valid = m is not None
    if m is not None and m["ipv6"] is not None:
        try:
            IPv6Address(m["ipv6"])
        except ValueError:
            valid = False
    if m is not None and m["port"] is not None:
        valid = valid and int(m["port"]) <= 65535 and m["port"] != _DEFAULT_PORTS.get(m["scheme"])
    if not valid:
        raise ValueError(
            f"allowed_origins: {origin!r} is not an origin as browsers send it: 'https://app.example' or "
            "'http://localhost:3000', in lower case, without a path, a trailing '/' or the scheme's default port"
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class CORSConfig:
    """Lets pages of other web origins read responses (``Application(cors=...)`` or a route's ``cors=``).

    A route's config replaces the application's as a whole. The server adds
    the headers to every response, errors included, and answers preflight
    requests itself, before middlewares and handlers.

    It protects nothing: a browser still sends the requests of other sites,
    and other clients ignore CORS. See the documentation on CSRF.
    """

    #: Exact origins such as ``"https://app.example"``, or only ``"*"`` for
    #: any site (not with :attr:`allow_credentials`). Empty: no other origin.
    allowed_origins: Collection[str]
    #: Methods a preflight may ask for; ``None``: all that the path has a route for. ``GET`` includes ``HEAD``.
    allowed_methods: Collection[str] | None = None
    #: Request headers a preflight may ask for, in any case.
    allowed_headers: Collection[str] = ()
    #: Response headers that scripts may read, besides the few that they always can.
    expose_headers: Collection[str] = ()
    #: Whether scripts may read responses to requests with cookies or other credentials.
    allow_credentials: bool = False
    #: Seconds a browser may reuse the answer to a preflight; ``None``: its default (5 seconds), 0: never.
    max_age: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.allow_credentials, bool):
            raise TypeError(f"allow_credentials must be a bool, got {type(self.allow_credentials).__name__}")
        origins = _strings("allowed_origins", self.allowed_origins)
        if "*" in origins:
            if len(origins) > 1:
                raise ValueError("allowed_origins: '*' must be the only entry")
            if self.allow_credentials:
                raise ValueError("allow_credentials needs exact allowed_origins, not '*'")
        else:
            for origin in origins:
                _check_origin(origin)
        methods = self.allowed_methods
        if methods is not None:
            methods = tuple(dict.fromkeys(str.upper(m) for m in _tokens("allowed_methods", methods)))
        max_age = self.max_age
        if max_age is not None:
            if not isinstance(max_age, int) or isinstance(max_age, bool):
                raise TypeError(f"max_age must be an int, got {type(max_age).__name__}")
            if max_age < 0:
                raise ValueError(f"max_age must be >= 0, got {max_age!r}")
        # Own, normalized copies: the caller's lists may change later.
        object.__setattr__(self, "allowed_origins", origins)
        object.__setattr__(self, "allowed_methods", methods)
        for name in ("allowed_headers", "expose_headers"):
            names = dict.fromkeys(n.lower() for n in _tokens(name, getattr(self, name)))
            object.__setattr__(self, name, tuple(names))

    def _allowed_origin(self, request: Request) -> str | None:
        """The ``Access-Control-Allow-Origin`` for ``request``; ``None``: not allowed."""
        if "*" in self.allowed_origins:
            return "*"
        origins = request.headers.get_all("origin")
        return origins[0] if len(origins) == 1 and origins[0] in self.allowed_origins else None

    def _refusal(self, request: Request, method: str) -> str | None:
        """Why the preflight ``request`` for ``method`` is refused; ``None``: it is not."""
        if self._allowed_origin(request) is None:
            return "origin not allowed"
        methods = self.allowed_methods
        if methods is not None and method not in methods and not (method == "HEAD" and "GET" in methods):
            return "method not allowed"
        lines = request.headers.get_all("access-control-request-headers")
        names = {name.strip().lower() for line in lines for name in line.split(",")}
        if not names <= {"", *self.allowed_headers}:
            return "request header not allowed"
        return None

    def _preflight_headers(self, method: str) -> dict[str, str]:
        """The headers of an accepted preflight besides those of every response.

        Only the method asked for: the others of the path may have another config.
        """
        headers = {"Access-Control-Allow-Methods": method}
        if self.allowed_headers:
            headers["Access-Control-Allow-Headers"] = ", ".join(self.allowed_headers)
        if self.max_age is not None:
            headers["Access-Control-Max-Age"] = str(self.max_age)
        return headers

    def _apply(self, request: Request, fields: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
        """The header ``fields`` of the response to ``request`` with those of this config."""
        out = [field for field in fields if field[0].lower() not in _OWNED]
        if self.allowed_origins and "*" not in self.allowed_origins:
            # Also without an allowed Origin: a cache must not serve that response to an allowed one.
            out = _vary_by_origin(out)
        origin = self._allowed_origin(request)
        if origin is not None:
            out.append(("Access-Control-Allow-Origin", origin))
            if self.allow_credentials:
                out.append(("Access-Control-Allow-Credentials", "true"))
            if self.expose_headers:
                out.append(("Access-Control-Expose-Headers", ", ".join(self.expose_headers)))
        return out


def _vary_by_origin(fields: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """``fields`` with ``Origin`` in a single ``Vary`` field."""
    vary = [name.strip() for key, value in fields if key.lower() == "vary" for name in value.split(",")]
    vary = [name for name in vary if name]
    if not {"*", "origin"}.isdisjoint(name.lower() for name in vary):
        return fields
    out = [field for field in fields if field[0].lower() != "vary"]
    out.append(("Vary", ", ".join([*vary, "Origin"])))
    return out


def check_cors(value: object) -> None:
    """Validate a ``cors`` option (``None``: not set)."""
    if value is not None and not isinstance(value, CORSConfig):
        raise TypeError(f"cors must be a CORSConfig, got {type(value).__name__}")


def cors_policy(request: Request) -> CORSConfig | None:
    """The config for ``request``: its route's, else the application's."""
    route = request.match_info.route
    if route is not None and route.cors is not None:
        return route.cors
    return request.app.cors


def requested_method(request: Request) -> str | None:
    """The method a CORS preflight asks for; ``None``: ``request`` is no preflight (Fetch standard 3.2)."""
    if request.method != "OPTIONS" or "origin" not in request.headers:
        return None
    methods = request.headers.get_all("access-control-request-method")
    return methods[0] if len(methods) == 1 and is_token(methods[0]) else None
