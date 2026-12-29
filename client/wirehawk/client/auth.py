"""Authentication flows (Basic, Bearer, Digest, custom)."""

from __future__ import annotations

import base64
import hashlib
import os
import re
import time
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable, Generator
from dataclasses import dataclass, field
from typing import cast

from .models import Request, Response

__all__ = ["Auth", "BasicAuth", "BearerAuth", "DigestAuth", "FunctionAuth", "NoAuth"]

#: ``auth_flow()``'s generator type. Auth flows are sans-I/O and serve both
#: client forms: they receive a :class:`SyncResponse` from ``SyncClient`` and
#: an :class:`AsyncResponse` from ``AsyncClient`` (status and headers only;
#: the body of a streamed response is not read for them).
AuthFlow = Generator[Request, Response, None]


class Auth(ABC):
    """Base class for authentication schemes.

    ``auth_flow`` is a generator: yield the request to send; the client sends
    it and sends the response back in. Yield again to retry (e.g. after a
    401 challenge); return to finish with the last response.
    """

    @abstractmethod
    def auth_flow(self, request: Request) -> AuthFlow: ...


class NoAuth(Auth):
    def auth_flow(self, request: Request) -> AuthFlow:
        yield request


@dataclass(frozen=True, slots=True)
class BasicAuth(Auth):
    """RFC 7617 Basic authentication."""

    username: str
    password: str = field(repr=False, default="")

    @property
    def header(self) -> str:
        token = base64.b64encode(f"{self.username}:{self.password}".encode()).decode("ascii")
        return f"Basic {token}"

    def auth_flow(self, request: Request) -> AuthFlow:
        request.headers["Authorization"] = self.header
        yield request


@dataclass(frozen=True, slots=True)
class BearerAuth(Auth):
    """RFC 6750 bearer token."""

    token: str = field(repr=False)

    def auth_flow(self, request: Request) -> AuthFlow:
        request.headers["Authorization"] = f"Bearer {self.token}"
        yield request


@dataclass(frozen=True, slots=True)
class FunctionAuth(Auth):
    """Wrap a ``callable(request) -> request`` (e.g. request signing).

    An ``async def`` one, for example to fetch a token, needs
    :class:`~wirehawk.client.AsyncClient`.
    """

    func: Callable[[Request], Request] | Callable[[Request], Awaitable[Request]]

    def auth_flow(self, request: Request) -> AuthFlow:
        yield cast(Request, self.func(request))  # the client awaits it if it has to


_TOKEN = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
#: RFC 9110 11.6.1, scanned left to right: an auth-param (``token = (token /
#: quoted-string)``), else a token68 after a scheme, else an auth-scheme.
_AUTH_PARAM = re.compile(rf'[\s,]*({_TOKEN})[ \t]*=[ \t]*(?:"((?:[^"\\]|\\.)*)"|({_TOKEN}))[ \t]*(?=,|$)')
_TOKEN68 = re.compile(r"[ \t]*[A-Za-z0-9._~+/-]+=*[ \t]*(?=,|$)")
_AUTH_SCHEME = re.compile(rf"[\s,]*({_TOKEN})")
_QUOTED_PAIR = re.compile(r"\\(.)", re.DOTALL)
_QUOTE_SPECIALS = re.compile(r'(["\\])')
#: Supported algorithms, weakest first (RFC 7616 3.7: prefer the strongest).
_ALGORITHMS: dict[str, Callable[[bytes], str]] = {
    "MD5": lambda b: hashlib.md5(b, usedforsecurity=False).hexdigest(),
    "SHA-256": lambda b: hashlib.sha256(b).hexdigest(),
    "SHA-512-256": lambda b: hashlib.new("sha512_256", b).hexdigest(),
}
_STRENGTH = {name: rank for rank, name in enumerate(_ALGORITHMS)}


def _base_algorithm(challenge: dict[str, str]) -> str:
    return challenge.get("algorithm", "MD5").upper().removesuffix("-SESS")


def _parse_challenges(value: str) -> list[tuple[str, dict[str, str]]]:
    """The challenges of one ``WWW-Authenticate`` field value (RFC 9110 11.6.1).

    One field may hold several challenges (``Basic realm="a", Digest
    realm="b", nonce="n"``): each is ``(scheme lower-cased, auth-params with
    lower-cased names and quoted-strings unescaped)``; a token68 is skipped.
    Parsing stops at the first malformed element.
    """
    challenges: list[tuple[str, dict[str, str]]] = []
    pos, end = 0, len(value)
    while pos < end:
        if challenges and (m := _AUTH_PARAM.match(value, pos)):
            quoted = m.group(2)
            challenges[-1][1][m.group(1).lower()] = (
                _QUOTED_PAIR.sub(r"\1", quoted) if quoted is not None else m.group(3)
            )
            pos = m.end()
        elif m := _AUTH_SCHEME.match(value, pos):
            challenges.append((m.group(1).lower(), {}))
            pos = m.end()
            if t68 := _TOKEN68.match(value, pos):
                pos = t68.end()
        elif value[pos:].strip(" \t,"):
            break  # malformed
        else:
            pos = end
    return challenges


def _quote(value: str) -> str:
    """``value`` as a quoted-string (RFC 9110 5.6.4): ``"`` and ``\\`` escaped."""
    return '"' + _QUOTE_SPECIALS.sub(r"\\\1", value) + '"'


def _qops(challenge: dict[str, str]) -> list[str]:
    return [q.strip() for q in challenge.get("qop", "").split(",") if q.strip()]


def _supported(challenge: dict[str, str]) -> bool:
    """Whether :class:`DigestAuth` can answer ``challenge`` (algorithm known; qop absent or offering auth)."""
    if _base_algorithm(challenge) not in _ALGORITHMS:
        return False
    qops = _qops(challenge)
    return not qops or "auth" in qops


class DigestAuth(Auth):
    """RFC 7616 HTTP Digest authentication (MD5, SHA-256, SHA-512-256, their ``-sess`` variants; qop=auth).

    Of the ``Digest`` challenges this class supports, the one with the
    strongest algorithm is answered (SHA-512-256, then SHA-256, then MD5; the
    first on a tie; RFC 7616 3.7). When there is none (an unknown algorithm,
    only ``qop=auth-int``), the 401 response is returned to the caller
    unchanged, as for a server without a Digest challenge.
    """

    __slots__ = ("_last_nonce", "_nonce_count", "password", "username")

    def __init__(self, username: str, password: str) -> None:
        self.username = username
        self.password = password
        self._nonce_count = 0
        self._last_nonce = ""

    def __repr__(self) -> str:
        return f"DigestAuth(username={self.username!r})"

    def auth_flow(self, request: Request) -> AuthFlow:
        response = yield request
        if response.status_code != 401:
            return
        best: dict[str, str] | None = None
        for value in response.headers.get_all("www-authenticate"):
            for scheme, params in _parse_challenges(value):
                if (
                    scheme == "digest"
                    and _supported(params)
                    and (best is None or _STRENGTH[_base_algorithm(params)] > _STRENGTH[_base_algorithm(best)])
                ):
                    best = params
        if best is not None:
            request.headers["Authorization"] = self._authorization(request, best)
            yield request

    def _authorization(self, request: Request, ch: dict[str, str]) -> str:
        realm = ch.get("realm", "")
        nonce = ch.get("nonce", "")
        algorithm = ch.get("algorithm", "MD5").upper()
        h = _ALGORITHMS[algorithm.removesuffix("-SESS")]
        session = algorithm.endswith("-SESS")
        qops = _qops(ch)
        if nonce == self._last_nonce:
            self._nonce_count += 1
        else:
            self._nonce_count = 1
            self._last_nonce = nonce
        nc = f"{self._nonce_count:08x}"
        cnonce = hashlib.sha256(os.urandom(16) + str(time.time()).encode()).hexdigest()[:16]
        uri = request.url.target
        ha1 = h(f"{self.username}:{realm}:{self.password}".encode())
        if session:
            ha1 = h(f"{ha1}:{nonce}:{cnonce}".encode())
        ha2 = h(f"{request.method}:{uri}".encode())
        if "auth" in qops:
            resp = h(f"{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}".encode())
        else:  # no qop (RFC 2069 compatibility)
            resp = h(f"{ha1}:{nonce}:{ha2}".encode())
        parts = [
            f"username={_quote(self.username)}",
            f"realm={_quote(realm)}",
            f"nonce={_quote(nonce)}",
            f"uri={_quote(uri)}",
            f'response="{resp}"',
            f"algorithm={algorithm}",
        ]
        if "opaque" in ch:
            parts.append(f"opaque={_quote(ch['opaque'])}")
        if "auth" in qops:
            parts += ["qop=auth", f"nc={nc}", f'cnonce="{cnonce}"']
        return "Digest " + ", ".join(parts)
