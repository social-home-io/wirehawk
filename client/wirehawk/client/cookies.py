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
  Cookies set without a domain are not capped while they wait for the jar's
  origin; binding the jar stores them one after another, caps included.

Cookies are indexed by domain: storing or looking up a cookie touches the
request host's own domains (``a.b.example.com``, ``b.example.com``, ...),
not the whole jar. A fully qualified host or domain (``example.com.``) is
matched without its trailing dot. A dot on its own matches no cookies.
"""

from __future__ import annotations

import ipaddress
import threading
import time
from collections.abc import Container, Iterator, Mapping
from dataclasses import dataclass, field

from wirehawk.http import URL
from wirehawk.http.cookies import MAX_AGE_LIMIT, SetCookie

__all__ = ["Cookie", "CookieJar"]


@dataclass(slots=True)
class Cookie:
    name: str
    value: str = field(repr=False)  # often a session token: compared, never shown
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
        host = _canonical(url.host)
        return self._matches(host, dict.fromkeys(_domains_of(host)), url.path or "/", _secure_scheme(url))

    def _matches(self, host: str, domains: Container[str], path: str, secure: bool) -> bool:
        """:meth:`matches` for a URL taken apart, which the jar does once; ``domains``: :func:`_domains_of` its host."""
        if self.domain != host and (self.host_only or self.domain not in domains):
            return False
        if self.secure and not secure:
            return False
        return _path_match(path, self.path)


def _is_ip(host: str) -> bool:
    # Asked for many domains when a cookie is stored. The error for a name is the slow part, and only
    # an address has a colon or ends with a digit.
    if ":" not in host and not host[-1:].isdigit():
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _canonical(host: str) -> str:
    """``host`` without the one trailing dot of a fully qualified name."""
    return host[:-1] if host.endswith(".") else host


def _domains_of(host: str) -> Iterator[str]:
    """The domains a cookie for ``host`` can be stored under: itself, then each parent."""
    yield host
    if _is_ip(host):
        return
    dot = host.find(".")
    while dot >= 0:
        host = host[dot + 1 :]
        if host:
            yield host
        dot = host.find(".")


def _has_prefix(name: str, prefix: str) -> bool:
    """RFC 6265bis 4.1.3: cookie name prefixes match case-insensitively."""
    return name[: len(prefix)].lower() == prefix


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
    labels = [label for label in domain.split(".") if label]  # "com.." is "com"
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


_Bucket = dict[tuple[str, str], Cookie]  # (path, name) -> cookie, one domain


def _put(bucket: _Bucket, cookie: Cookie) -> bool:
    """Add ``cookie`` as the last one of ``bucket``; ``True`` when it replaced one."""
    key = (cookie.path, cookie.name)
    old = bucket.pop(key, None)
    if old is not None:
        cookie.created = old.created  # RFC 6265 5.3 step 11.3
    bucket[key] = cookie
    return old is not None


class CookieJar:
    """Thread-safe cookie storage keyed by (domain, path, name).

    Cookies set without a domain belong to a single host. Both
    ``SyncClient`` and ``AsyncClient`` bind the jar to their ``base_url``
    or to the first request when preparing its headers, even if the jar is
    empty. Redirects do not change the binding. The jar also stays bound if
    ``address_filter`` then refuses the request, or if name resolution or the
    connection fails. If others choose the first URL, use ``base_url``,
    :meth:`bind` or an explicit ``domain=`` (with ``secure=True`` for https
    only) in advance.

    A standalone jar binds on :meth:`bind` or the first lookup with a
    nonempty host after stripping one trailing dot. Looking up ``http://./``
    leaves the binding unchanged. A client's first request to that URL
    binds the jar to ``.``, which matches no cookies.

    The first binding survives :meth:`clear`. Cookies set without a domain
    become host-only cookies (``Secure`` for an https origin). For other
    hosts, pass ``domain=`` to :meth:`set`. The same ``path`` and ``secure``
    restrictions apply before and after binding.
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
        #: domain -> that domain's cookies.
        self._domains: dict[str, _Bucket] = {}
        self._count = 0
        #: Domain-less cookies waiting for :meth:`bind` (their ``domain`` is empty until then).
        self._pending: _Bucket = {("/", name): Cookie(name, value, "") for name, value in (cookies or {}).items()}
        self._origin: URL | None = None
        self.max_per_domain = max_per_domain
        self.max_total = max_total

    # ------------------------------------------------------------ origin of domain-less cookies
    @property
    def origin(self) -> URL | None:
        """Scheme, host and port of the URL domain-less cookies are bound to.

        ``None`` until the jar is bound. The binding survives :meth:`clear`.
        It keeps the host as parsed, including a trailing dot, and omits
        credentials, path, query and fragment. Cookie matching ignores the
        trailing dot.
        """
        return self._origin

    def bind(self, url: URL) -> None:
        """Bind domain-less cookies to the origin of ``url`` (the first binding wins).

        Pass a full URL with a host. Binding to a path such as
        ``URL.parse("api.example.com")`` or to ``URL.parse("http://./")``
        leaves no host for matching. The binding is permanent, so the jar
        never sends cookies set without a domain.
        """
        with self._lock:
            self._bind_locked(url)

    def _bind_locked(self, url: URL) -> None:
        if self._origin is not None:
            return
        origin = URL(scheme=url.scheme, host=url.host, port=url.port)  # nothing else: the rest may hold secrets
        pending, self._pending = self._pending, {}
        for cookie in pending.values():
            self._store_at_origin(cookie, origin)
        self._origin = origin  # last: cookies_for() reads it without the lock

    def _store_at_origin(self, cookie: Cookie, origin: URL) -> None:
        """Store a domain-less cookie as a host-only one of ``origin`` (lock held)."""
        cookie.domain = _canonical(origin.host)
        cookie.secure = cookie.secure or _secure_scheme(origin)
        self._store(cookie)

    def set(self, name: str, value: str, *, domain: str = "", path: str = "/", secure: bool = False) -> None:
        """Store a cookie; without ``domain`` it belongs to the jar's :attr:`origin` (see the class doc)."""
        with self._lock:
            if domain:
                domain = _canonical(domain.lstrip(".").lower())
                self._store(Cookie(name, value, domain, path, host_only=False, secure=secure))
                return
            cookie = Cookie(name, value, "", path, secure=secure)
            if self._origin is None:
                _put(self._pending, cookie)
            else:
                self._store_at_origin(cookie, self._origin)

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
        host = _canonical(url.host)
        domain = _canonical(sc.domain or "")
        host_only = not domain
        if host_only:
            domain = host
        elif domain == host:
            # RFC 6265 5.3 step 5: a public-suffix domain equal to the host is host-only.
            host_only = _is_public_suffix_like(domain)
        elif not _domain_match(host, domain) or _is_public_suffix_like(domain):
            return  # foreign, top-level or registry domain: reject
        if sc.secure and not secure_origin:
            return  # RFC 6265bis: only secure origins set Secure cookies
        name = sc.name
        if _has_prefix(name, "__secure-") and not (sc.secure and secure_origin):
            return
        if _has_prefix(name, "__host-") and not (sc.secure and secure_origin and host_only and sc.path == "/"):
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
                self._remove(cookie)
            else:
                self._store(cookie)

    def _remove(self, cookie: Cookie) -> None:
        """Drop the cookie stored under ``cookie``'s key, if any (lock held)."""
        bucket = self._domains.get(cookie.domain)
        if bucket is not None and bucket.pop((cookie.path, cookie.name), None) is not None:
            self._count -= 1
            if not bucket:
                del self._domains[cookie.domain]

    def _store(self, cookie: Cookie) -> None:
        """Insert or replace ``cookie`` and enforce the caps (lock held)."""
        bucket = self._domains.setdefault(cookie.domain, {})
        if not _put(bucket, cookie):
            self._count += 1
        if len(bucket) > self.max_per_domain:
            self._evict(list(bucket.values()), len(bucket) - self.max_per_domain)
        if self._count > self.max_total:  # rare: the only whole-jar scan
            self._evict([c for b in self._domains.values() for c in b.values()], self._count - self.max_total)

    def _evict(self, candidates: list[Cookie], count: int) -> None:
        now = time.time()
        # Expired cookies first, then the least recently used (RFC 6265 5.3 step 12).
        candidates.sort(key=lambda c: (not c.expired(now), c.last_access or c.created))
        for c in candidates[:count]:
            self._remove(c)

    def _shadows_secure(self, new: Cookie) -> bool:
        # Secure cookies of the same name on a domain that domain-matches the
        # new one either way; only the domain keys are scanned, not every cookie.
        for domain, bucket in self._domains.items():
            if not (_domain_match(domain, new.domain) or _domain_match(new.domain, domain)):
                continue
            for c in bucket.values():
                if c.secure and c.name == new.name and _path_match(new.path, c.path):
                    return True
        return False

    # ------------------------------------------------------------ Cookie header
    def cookies_for(self, url: URL) -> list[Cookie]:
        """The cookies to send to ``url`` in Cookie-header order (longest path first).

        The first lookup binds the jar even if it holds no cookies.
        If removing one trailing dot leaves the host empty (as in
        ``/path`` or ``http://./``), the lookup returns no cookies and
        leaves the binding unchanged.
        """
        host = _canonical(url.host)
        if not host:
            return []
        if self._origin is not None and not self._count:  # bound: no cookie is pending
            return []
        now = time.time()
        # What all cookies are compared with; the domains in order, and quick to look up.
        domains, path, secure = dict.fromkeys(_domains_of(host)), url.path or "/", _secure_scheme(url)
        matching: list[Cookie] = []
        with self._lock:
            self._bind_locked(url)
            for domain in domains:
                bucket = self._domains.get(domain)
                if bucket is None:
                    continue
                for c in list(bucket.values()):
                    if c.expires is not None and c.expired(now):
                        self._remove(c)
                    elif c._matches(host, domains, path, secure):
                        matching.append(c)
            if len(matching) > 1:
                matching.sort(key=lambda c: (-len(c.path), c.created))
            for c in matching:
                c.last_access = now
        return matching

    def header_for(self, url: URL) -> str | None:
        """The Cookie header value for a request to ``url``; it binds the jar as :meth:`cookies_for` does."""
        return "; ".join(f"{c.name}={c.value}" for c in self.cookies_for(url)) or None

    def clear(self) -> None:
        """Drop all cookies; the jar's :attr:`origin` stays."""
        with self._lock:
            self._domains.clear()
            self._count = 0
            self._pending.clear()

    def _purge_expired_locked(self) -> None:
        """Drop every expired cookie (lock held); requests purge only their host's domains."""
        now = time.time()
        expired = [c for bucket in self._domains.values() for c in bucket.values() if c.expired(now)]
        for c in expired:
            self._remove(c)

    def __iter__(self) -> Iterator[Cookie]:
        """The stored cookies; expired ones are dropped first."""
        with self._lock:
            self._purge_expired_locked()
            return iter([c for bucket in self._domains.values() for c in bucket.values()])

    def __len__(self) -> int:
        with self._lock:
            self._purge_expired_locked()
            return self._count + len(self._pending)

    def get(self, name: str, default: str | None = None) -> str | None:
        """The value of the cookie called ``name``; of several (other paths or domains) the first in the jar."""
        with self._lock:
            self._purge_expired_locked()
            for bucket in (self._pending, *self._domains.values()):
                for c in bucket.values():
                    if c.name == name:
                        return c.value
        return default
