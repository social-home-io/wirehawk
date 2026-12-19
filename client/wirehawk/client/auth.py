"""Authentication flows (Basic, Bearer, Digest, custom)."""

from __future__ import annotations

import base64
import hashlib
import os
import re
import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Generator
from dataclasses import dataclass, field

from .models import Request, Response

__all__ = ["Auth", "BasicAuth", "BearerAuth", "DigestAuth", "FunctionAuth", "NoAuth"]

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
    """Wrap a ``callable(request) -> request`` (e.g. request signing)."""

    func: Callable[[Request], Request]

    def auth_flow(self, request: Request) -> AuthFlow:
        yield self.func(request)


_DIGEST_PARAM = re.compile(r'(\w+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^\s,]+))')
_ALGORITHMS: dict[str, Callable[[bytes], str]] = {
    "MD5": lambda b: hashlib.md5(b, usedforsecurity=False).hexdigest(),
    "SHA-256": lambda b: hashlib.sha256(b).hexdigest(),
    "SHA-512-256": lambda b: hashlib.new("sha512_256", b).hexdigest(),
}


def _qops(challenge: dict[str, str]) -> list[str]:
    return [q.strip() for q in challenge.get("qop", "").split(",") if q.strip()]


def _supported(challenge: dict[str, str]) -> bool:
    """Whether :class:`DigestAuth` can answer ``challenge`` (algorithm known; qop absent or offering auth)."""
    if challenge.get("algorithm", "MD5").upper().removesuffix("-SESS") not in _ALGORITHMS:
        return False
    qops = _qops(challenge)
    return not qops or "auth" in qops


class DigestAuth(Auth):
    """RFC 7616 HTTP Digest authentication (MD5, SHA-256, SHA-512-256, their ``-sess`` variants; qop=auth).

    The first ``Digest`` challenge this class supports is answered. When there
    is none (an unknown algorithm, only ``qop=auth-int``), the 401 response is
    returned to the caller unchanged, as for a server without a Digest challenge.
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
        for value in response.headers.get_all("www-authenticate"):
            if not value.lower().startswith("digest "):
                continue
            params = {
                m.group(1).lower(): (m.group(2) if m.group(2) is not None else m.group(3))
                for m in _DIGEST_PARAM.finditer(value[7:])
            }
            if _supported(params):
                request.headers["Authorization"] = self._authorization(request, params)
                yield request
                return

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
            f'username="{self.username}"',
            f'realm="{realm}"',
            f'nonce="{nonce}"',
            f'uri="{uri}"',
            f'response="{resp}"',
            f"algorithm={algorithm}",
        ]
        if "opaque" in ch:
            parts.append(f'opaque="{ch["opaque"]}"')
        if "auth" in qops:
            parts += ["qop=auth", f"nc={nc}", f'cnonce="{cnonce}"']
        return "Digest " + ", ".join(parts)
