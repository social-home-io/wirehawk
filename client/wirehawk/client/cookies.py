"""A small RFC 6265 cookie jar for the client."""

from __future__ import annotations

import ipaddress
import threading
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
from http.cookies import CookieError, SimpleCookie

from wirehawk.http import URL

__all__ = ["Cookie", "CookieJar"]


@dataclass(slots=True)
class Cookie:
    name: str
    value: str
    domain: str
    path: str = "/"
    host_only: bool = True
    secure: bool = False
    http_only: bool = False
    same_site: str = ""
    expires: float | None = None  # unix time; None = session cookie
    created: float = field(default_factory=time.time)

    def expired(self, now: float | None = None) -> bool:
        return self.expires is not None and self.expires <= (now or time.time())

    def matches(self, url: URL) -> bool:
        host = url.host
        if self.host_only:
            if host != self.domain:
                return False
        elif not _domain_match(host, self.domain):
            return False
        if self.secure and url.scheme not in ("https", "wss"):
            return False
        return _path_match(url.path or "/", self.path)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _domain_match(host: str, domain: str) -> bool:
    if host == domain:
        return True
    return host.endswith("." + domain) and not _is_ip(host)


def _path_match(req_path: str, cookie_path: str) -> bool:
    if req_path == cookie_path:
        return True
    if req_path.startswith(cookie_path):
        return cookie_path.endswith("/") or req_path[len(cookie_path)] == "/"
    return False


# Without a bundled Public Suffix List, refuse the common "<sld>.<cc>"
# registry suffixes (co.uk, com.au, ac.jp, ...) as cookie domains.
_REGISTRY_SLDS = frozenset({"co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "ltd", "plc", "nic"})


def _is_public_suffix_like(domain: str) -> bool:
    labels = domain.split(".")
    if len(labels) < 2:
        return True
    return len(labels) == 2 and len(labels[1]) == 2 and labels[0] in _REGISTRY_SLDS


def _bad_value(value: str) -> bool:
    return any(c == ";" or ord(c) < 0x20 or ord(c) == 0x7F for c in value)


def _default_path(url: URL) -> str:
    p = url.path or "/"
    if not p.startswith("/") or p.count("/") <= 1:
        return "/"
    return p[: p.rfind("/")]


class CookieJar:
    """Thread-safe cookie storage keyed by (domain, path, name)."""

    def __init__(self, cookies: Mapping[str, str] | None = None) -> None:
        self._lock = threading.Lock()
        self._cookies: dict[tuple[str, str, str], Cookie] = {}
        self._loose: dict[str, str] = dict(cookies or {})  # sent to every host

    def set(self, name: str, value: str, *, domain: str = "", path: str = "/") -> None:
        if not domain:
            self._loose[name] = value
            return
        with self._lock:
            self._cookies[(domain, path, name)] = Cookie(name, value, domain.lstrip("."), path, host_only=False)

    def extract(self, url: URL, set_cookie_headers: list[str]) -> None:
        """Store cookies from Set-Cookie headers of a response to ``url``."""
        now = time.time()
        for header in set_cookie_headers:
            parsed = SimpleCookie()
            try:
                parsed.load(header)
            except CookieError:
                continue
            secure_origin = url.scheme in ("https", "wss")
            for morsel in parsed.values():
                # SimpleCookie decodes \ooo escapes: never let a value smuggle
                # a separator or control character into our Cookie header.
                if _bad_value(morsel.value) or _bad_value(morsel.key):
                    continue
                domain = morsel["domain"].lower().lstrip(".")
                host_only = not domain
                if host_only:
                    domain = url.host
                elif not _domain_match(url.host, domain) or _is_public_suffix_like(domain):
                    continue  # foreign, top-level or registry domain: reject
                secure = bool(morsel["secure"])
                if secure and not secure_origin:
                    continue  # RFC 6265bis: only secure origins set Secure cookies
                name = morsel.key
                if name.startswith("__Secure-") and not (secure and secure_origin):
                    continue
                if name.startswith("__Host-") and not (
                    secure and secure_origin and host_only and morsel["path"] in ("", "/")
                ):
                    continue
                path = morsel["path"] if morsel["path"].startswith("/") else _default_path(url)
                expires: float | None = None
                if morsel["max-age"]:
                    try:
                        expires = now + int(morsel["max-age"])
                    except ValueError:
                        expires = None
                elif morsel["expires"]:
                    try:
                        expires = parsedate_to_datetime(morsel["expires"]).timestamp()
                    except (TypeError, ValueError):
                        expires = None
                cookie = Cookie(
                    name=morsel.key,
                    value=morsel.value,
                    domain=domain,
                    path=path,
                    host_only=host_only,
                    secure=secure,
                    http_only=bool(morsel["httponly"]),
                    same_site=str(morsel["samesite"] or ""),
                    expires=expires,
                )
                key = (domain, path, cookie.name)
                with self._lock:
                    if not secure_origin and self._shadows_secure(cookie):
                        continue  # an insecure origin may not overwrite a Secure cookie
                    if cookie.expired(now):
                        self._cookies.pop(key, None)
                    else:
                        self._cookies[key] = cookie

    def _shadows_secure(self, new: Cookie) -> bool:
        for c in self._cookies.values():
            if (
                c.secure
                and c.name == new.name
                and (_domain_match(c.domain, new.domain) or _domain_match(new.domain, c.domain))
                and _path_match(new.path, c.path)
            ):
                return True
        return False

    def header_for(self, url: URL) -> str | None:
        """The Cookie header value for a request to ``url``."""
        if not self._cookies:
            return "; ".join(f"{k}={v}" for k, v in self._loose.items()) or None
        now = time.time()
        with self._lock:
            for key in [k for k, c in self._cookies.items() if c.expired(now)]:
                del self._cookies[key]
            matching = sorted(
                (c for c in self._cookies.values() if c.matches(url)),
                key=lambda c: (-len(c.path), c.created),
            )
        pairs = [f"{c.name}={c.value}" for c in matching]
        pairs += [f"{k}={v}" for k, v in self._loose.items()]
        return "; ".join(pairs) or None

    def clear(self) -> None:
        with self._lock:
            self._cookies.clear()
        self._loose.clear()

    def __iter__(self) -> Iterator[Cookie]:
        with self._lock:
            return iter(list(self._cookies.values()))

    def __len__(self) -> int:
        return len(self._cookies) + len(self._loose)

    def get(self, name: str, default: str | None = None) -> str | None:
        if name in self._loose:
            return self._loose[name]
        with self._lock:
            for c in self._cookies.values():
                if c.name == name:
                    return c.value
        return default
