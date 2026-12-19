"""The client's cookie jar (RFC 6265 section 5.3 storage model, 6265bis refinements).

Limitations, by design (no bundled Public Suffix List):

* ``Domain`` attributes naming a single label (``com``, ``localhost``) or a
  ``<registry>.<cc>`` pair (``co.uk``, ``com.au``, ...) are refused, unless the
  domain *is* the request host (then the cookie becomes host-only, RFC 6265
  5.3 step 5). Other public suffixes (``github.io``, ``s3.amazonaws.com``, ...)
  are not recognised: a client that talks to mutually distrusting tenants of
  one such suffix should use one jar per tenant, or ``cookie_jar=False``.
* Storage is capped (RFC 6265 section 6.1 minimums): 50 cookies per domain
  and 3000 in total by default; the least recently used cookies are evicted.
"""

from __future__ import annotations

import ipaddress
import threading
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field

from wirehawk.http import URL
from wirehawk.http.cookies import MAX_AGE_LIMIT, SetCookie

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
    partitioned: bool = False
    created: float = field(default_factory=time.time)
    last_access: float = 0.0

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


def _default_path(url: URL) -> str:
    p = url.path or "/"
    if not p.startswith("/") or p.count("/") <= 1:
        return "/"
    return p[: p.rfind("/")]


def _secure_scheme(url: URL) -> bool:
    return url.scheme in ("https", "wss")


class CookieJar:
    """Thread-safe cookie storage keyed by (domain, path, name).

    Cookies set without a domain (``CookieJar({"k": "v"})``, ``jar.set("k", "v")``,
    ``Client(cookies=...)``) belong to one origin: the client's ``base_url``,
    otherwise the first URL a request goes to (see :meth:`bind`). They become
    host-only cookies for that host (``Secure`` when it is https), so they are
    never sent to another host, e.g. after a cross-origin redirect, nor over
    plain http when they were given for an https origin.
    """

    #: RFC 6265 section 6.1 minimum capacities.
    MAX_PER_DOMAIN = 50
    MAX_TOTAL = 3000

    def __init__(
        self,
        cookies: Mapping[str, str] | None = None,
        *,
        max_per_domain: int = MAX_PER_DOMAIN,
        max_total: int = MAX_TOTAL,
    ) -> None:
        if cookies is not None and not isinstance(cookies, Mapping):
            raise TypeError(f"cookies must be a mapping of name to value, not {type(cookies).__name__}")
        self._lock = threading.Lock()
        self._cookies: dict[tuple[str, str, str], Cookie] = {}
        #: Domain-less cookies waiting for :meth:`bind`.
        self._pending: dict[str, str] = dict(cookies or {})
        self._origin: URL | None = None
        self.max_per_domain = max_per_domain
        self.max_total = max_total

    # ------------------------------------------------------------ origin of domain-less cookies
    @property
    def origin(self) -> URL | None:
        """The URL domain-less cookies are bound to (``None`` until the first request)."""
        return self._origin

    def bind(self, url: URL) -> None:
        """Bind domain-less cookies to ``url``'s host (first call wins)."""
        with self._lock:
            self._bind_locked(url)

    def _bind_locked(self, url: URL) -> None:
        if self._origin is not None:
            return
        self._origin = url
        pending, self._pending = self._pending, {}
        for name, value in pending.items():
            self._store(self._origin_cookie(name, value, "/"))

    def _origin_cookie(self, name: str, value: str, path: str) -> Cookie:
        assert self._origin is not None
        return Cookie(name, value, self._origin.host, path, host_only=True, secure=_secure_scheme(self._origin))

    def set(self, name: str, value: str, *, domain: str = "", path: str = "/", secure: bool = False) -> None:
        """Store a cookie; without ``domain`` it belongs to the jar's :attr:`origin` (see the class doc)."""
        with self._lock:
            if domain:
                self._store(Cookie(name, value, domain.lstrip(".").lower(), path, host_only=False, secure=secure))
            elif self._origin is None:
                self._pending[name] = value
            else:
                cookie = self._origin_cookie(name, value, path)
                cookie.secure = cookie.secure or secure
                self._store(cookie)

    # ------------------------------------------------------------ Set-Cookie
    def extract(self, url: URL, set_cookie_headers: list[str]) -> None:
        """Store cookies from Set-Cookie headers of a response to ``url``."""
        now = time.time()
        for header in set_cookie_headers:
            parsed = SetCookie.parse(header)
            if parsed is not None:
                self._extract_one(url, parsed, now)

    def _extract_one(self, url: URL, sc: SetCookie, now: float) -> None:
        secure_origin = _secure_scheme(url)
        domain = sc.domain or ""
        host_only = not domain
        if host_only:
            domain = url.host
        elif domain == url.host:
            # RFC 6265 5.3 step 5: a public-suffix domain equal to the host is host-only.
            host_only = _is_public_suffix_like(domain)
        elif not _domain_match(url.host, domain) or _is_public_suffix_like(domain):
            return  # foreign, top-level or registry domain: reject
        if sc.secure and not secure_origin:
            return  # RFC 6265bis: only secure origins set Secure cookies
        name = sc.name
        if name.startswith("__Secure-") and not (sc.secure and secure_origin):
            return
        if name.startswith("__Host-") and not (sc.secure and secure_origin and host_only and sc.path == "/"):
            return
        expires: float | None = None
        if sc.max_age is not None:  # Max-Age wins over Expires
            expires = now + sc.max_age if sc.max_age > 0 else 0.0
        elif sc.expires is not None:
            expires = min(sc.expires.timestamp(), now + MAX_AGE_LIMIT)
        cookie = Cookie(
            name=name,
            value=sc.value,
            domain=domain,
            path=sc.path or _default_path(url),
            host_only=host_only,
            secure=sc.secure,
            http_only=sc.http_only,
            same_site=sc.same_site or "",
            expires=expires,
            partitioned=sc.partitioned,
        )
        with self._lock:
            if not secure_origin and self._shadows_secure(cookie):
                return  # an insecure origin may not overwrite a Secure cookie
            if cookie.expired(now):
                self._cookies.pop((cookie.domain, cookie.path, cookie.name), None)
            else:
                self._store(cookie)

    def _store(self, cookie: Cookie) -> None:
        """Insert or replace ``cookie`` and enforce the caps (lock held)."""
        key = (cookie.domain, cookie.path, cookie.name)
        old = self._cookies.pop(key, None)
        if old is not None:
            cookie.created = old.created  # RFC 6265 5.3 step 11.3
        self._cookies[key] = cookie
        same_domain = [c for c in self._cookies.values() if c.domain == cookie.domain]
        if len(same_domain) > self.max_per_domain:
            self._evict(same_domain, len(same_domain) - self.max_per_domain)
        if len(self._cookies) > self.max_total:
            self._evict(list(self._cookies.values()), len(self._cookies) - self.max_total)

    def _evict(self, candidates: list[Cookie], count: int) -> None:
        now = time.time()
        # Expired cookies first, then the least recently used (RFC 6265 5.3 step 12).
        candidates.sort(key=lambda c: (not c.expired(now), c.last_access or c.created))
        for c in candidates[:count]:
            del self._cookies[(c.domain, c.path, c.name)]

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

    # ------------------------------------------------------------ Cookie header
    def cookies_for(self, url: URL) -> list[Cookie]:
        """The cookies to send to ``url`` in Cookie-header order (longest path first)."""
        if not self._cookies and not self._pending:
            return []
        now = time.time()
        with self._lock:
            if self._pending:
                self._bind_locked(url)
            for key in [k for k, c in self._cookies.items() if c.expired(now)]:
                del self._cookies[key]
            matching = sorted(
                (c for c in self._cookies.values() if c.matches(url)),
                key=lambda c: (-len(c.path), c.created),
            )
            for c in matching:
                c.last_access = now
        return matching

    def header_for(self, url: URL) -> str | None:
        """The Cookie header value for a request to ``url``."""
        return "; ".join(f"{c.name}={c.value}" for c in self.cookies_for(url)) or None

    def clear(self) -> None:
        with self._lock:
            self._cookies.clear()
            self._pending.clear()

    def __iter__(self) -> Iterator[Cookie]:
        with self._lock:
            return iter(list(self._cookies.values()))

    def __len__(self) -> int:
        return len(self._cookies) + len(self._pending)

    def get(self, name: str, default: str | None = None) -> str | None:
        with self._lock:
            if name in self._pending:
                return self._pending[name]
            for c in self._cookies.values():
                if c.name == name:
                    return c.value
        return default
