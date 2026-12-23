"""Cookie syntax shared by the client and the server (RFC 6265, RFC 6265bis).

* :class:`SetCookie` parses a ``Set-Cookie`` header the way user agents do
  (RFC 6265 section 5.2: lenient, unknown attributes ignored) and serializes
  one with strict validation (RFC 6265 section 4.1: what servers send).
* :func:`iter_cookie_pairs` / :func:`parse_cookie_headers` read request
  ``Cookie`` headers (section 5.4, server side).

``http.cookies.SimpleCookie`` is not used anywhere: it implements the
obsolete RFC 2109 grammar, drops whole headers over one unknown attribute
(``Priority``, ``Partitioned`` before Python 3.14), turns attribute names into
phantom cookies and applies legacy octal quoting.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import format_datetime
from typing import Literal

__all__ = [
    "MAX_AGE_LIMIT",
    "SameSite",
    "SetCookie",
    "iter_cookie_pairs",
    "parse_cookie_date",
    "parse_cookie_headers",
]

SameSite = Literal["Strict", "Lax", "None"]

#: RFC 6265bis section 5.6: cookie lifetimes are capped at 400 days.
MAX_AGE_LIMIT = 400 * 24 * 3600

# RFC 9110 token: the allowed cookie-name characters.
_TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
# Request side: control characters (CTL) and DQUOTE never belong in a value;
# a pair that contains one is skipped, the rest of the header is kept.
_BAD_REQUEST_VALUE = re.compile(r'[\x00-\x1f\x7f"]')
# Response parsing (RFC 6265bis 5.6 step 4): a cookie whose name or value has a
# control character other than HTAB is ignored.
_BAD_PARSED = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
# Serializing (RFC 6265 4.1.1): cookie-octet, optionally inside DQUOTEs.
_COOKIE_VALUE = re.compile(r'"[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]*"|[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]*')
# Attribute values we write (Path, Domain): any CHAR except CTLs and ";".
_ATTR_VALUE = re.compile(r"[\x20-\x3a\x3c-\x7e]*")
_SAME_SITE: dict[str, SameSite] = {"strict": "Strict", "lax": "Lax", "none": "None"}

# RFC 6265bis 5.6 step 3 / 5.7: limits on what a user agent accepts.
_MAX_NAME_VALUE = 4096
_MAX_ATTRIBUTE_VALUE = 1024

# ---------------------------------------------------------------- cookie-date (RFC 6265 section 5.1.1)
_DATE_DELIMITERS = re.compile(r"[\x09\x20-\x2f\x3b-\x40\x5b-\x60\x7b-\x7e]+")
_TIME = re.compile(r"([0-9]{1,2}):([0-9]{1,2}):([0-9]{1,2})(?:[^0-9].*)?", re.DOTALL)
_DAY = re.compile(r"([0-9]{1,2})(?:[^0-9].*)?", re.DOTALL)
_YEAR = re.compile(r"([0-9]{2,4})(?:[^0-9].*)?", re.DOTALL)
_MONTHS = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")


def parse_cookie_date(value: str) -> datetime | None:
    """The date of an ``Expires`` attribute, or ``None`` when it is not a cookie-date."""
    time: tuple[int, int, int] | None = None
    day = month = year = None
    for token in _DATE_DELIMITERS.split(value):
        if not token:
            continue
        if time is None and (m := _TIME.fullmatch(token)):
            time = (int(m[1]), int(m[2]), int(m[3]))
        elif day is None and (m := _DAY.fullmatch(token)):
            day = int(m[1])
        elif month is None and token[:3].lower() in _MONTHS:
            month = _MONTHS.index(token[:3].lower()) + 1
        elif year is None and (m := _YEAR.fullmatch(token)):
            year = int(m[1])
    if time is None or day is None or month is None or year is None:
        return None
    if 70 <= year <= 99:
        year += 1900
    elif year <= 69:
        year += 2000
    hour, minute, second = time
    if year < 1601 or hour > 23 or minute > 59 or second > 59:
        return None
    try:
        return datetime(year, month, day, hour, minute, second, tzinfo=UTC)
    except ValueError:  # day 0, February 30, ...
        return None


def _parse_max_age(value: str) -> int | None:
    """``Max-Age`` per RFC 6265 5.2.2, clamped to :data:`MAX_AGE_LIMIT` (no overflow on huge values)."""
    digits = value[1:] if value[:1] == "-" else value
    if not digits or not digits.isascii() or not digits.isdigit():
        return None
    if value[0] == "-":
        return 0  # "expire now"; any non-positive age means the same
    # Never convert hundreds of digits: anything this long is over the limit. Leading zeros don't count.
    digits = digits.lstrip("0") or "0"
    return MAX_AGE_LIMIT if len(digits) > 9 else min(int(digits), MAX_AGE_LIMIT)


@dataclass(frozen=True, slots=True, kw_only=True)
class SetCookie:
    """One ``Set-Cookie`` header field: a cookie and its attributes.

    ``expires`` is timezone-aware (UTC). ``path`` / ``domain`` are ``None``
    when the attribute is absent (or, when parsed, unusable).
    """

    name: str
    value: str = field(repr=False)  # often a session token: compared, never shown
    expires: datetime | None = None
    max_age: int | None = None
    domain: str | None = None
    path: str | None = None
    secure: bool = False
    http_only: bool = False
    same_site: SameSite | None = None
    partitioned: bool = False

    # ------------------------------------------------------------ parsing (user agent)
    @classmethod
    def parse(cls, header: str) -> SetCookie | None:
        """Parse a ``Set-Cookie`` value (RFC 6265 5.2); ``None`` if it must be ignored.

        The name/value pair ends at the first ``;`` and splits at its first
        ``=``; attribute names are case-insensitive, the last occurrence of an
        attribute wins and unknown attributes are ignored.
        """
        pair, _, attributes = header.partition(";")
        name, sep, value = pair.partition("=")
        if not sep:
            return None
        name = name.strip(" \t")
        value = value.strip(" \t")
        if not name or len(name) + len(value) > _MAX_NAME_VALUE:
            return None
        if _BAD_PARSED.search(name) or _BAD_PARSED.search(value):
            return None
        expires: datetime | None = None
        max_age: int | None = None
        domain: str | None = None
        path: str | None = None
        secure = http_only = partitioned = False
        same_site: SameSite | None = None
        for attribute in attributes.split(";") if attributes else ():
            key, _, raw = attribute.partition("=")
            key = key.strip(" \t").lower()
            raw = raw.strip(" \t")
            if len(raw) > _MAX_ATTRIBUTE_VALUE:
                continue
            if key == "expires":
                expires = parse_cookie_date(raw) or expires
            elif key == "max-age":
                parsed_age = _parse_max_age(raw)
                if parsed_age is not None:
                    max_age = parsed_age
            elif key == "domain":
                if raw:
                    domain = raw.removeprefix(".").lower() or None
            elif key == "path":
                path = raw if raw.startswith("/") else None
            elif key == "secure":
                secure = True
            elif key == "httponly":
                http_only = True
            elif key == "samesite":
                same_site = _SAME_SITE.get(raw.lower(), same_site)
            elif key == "partitioned":
                partitioned = True
        return cls(
            name=name,
            value=value,
            expires=expires,
            max_age=max_age,
            domain=domain,
            path=path,
            secure=secure,
            http_only=http_only,
            same_site=same_site,
            partitioned=partitioned,
        )

    # ------------------------------------------------------------ serializing (server)
    def header_value(self) -> str:
        """The ``Set-Cookie`` field value; raises ``ValueError`` for anything RFC 6265 4.1 does not allow."""
        if not _TOKEN.fullmatch(self.name):
            raise ValueError(f"invalid cookie name: {self.name!r}")
        if not _COOKIE_VALUE.fullmatch(self.value):
            raise ValueError(f"invalid cookie value for {self.name!r}: use only cookie-octets (encode it first)")
        parts = [f"{self.name}={self.value}"]
        if self.expires is not None:
            parts.append(f"Expires={format_datetime(self.expires.astimezone(UTC), usegmt=True)}")
        if self.max_age is not None:
            if self.max_age < 0:
                raise ValueError("Max-Age must not be negative")
            parts.append(f"Max-Age={int(self.max_age)}")
        if self.domain is not None:
            if not self.domain or not _ATTR_VALUE.fullmatch(self.domain):
                raise ValueError(f"invalid cookie domain: {self.domain!r}")
            parts.append(f"Domain={self.domain}")
        if self.path is not None:
            if not self.path.startswith("/") or not _ATTR_VALUE.fullmatch(self.path):
                raise ValueError(f"invalid cookie path: {self.path!r}")
            parts.append(f"Path={self.path}")
        if self.secure:
            parts.append("Secure")
        if self.http_only:
            parts.append("HttpOnly")
        if self.same_site is not None:
            if self.same_site not in ("Strict", "Lax", "None"):
                raise ValueError(f"invalid SameSite value: {self.same_site!r}")
            if self.same_site == "None" and not self.secure:
                raise ValueError("SameSite=None needs secure=True (browsers reject it otherwise)")
            parts.append(f"SameSite={self.same_site}")
        if self.partitioned:
            if not self.secure:
                raise ValueError("Partitioned cookies need secure=True")
            parts.append("Partitioned")
        return "; ".join(parts)


# ---------------------------------------------------------------- request Cookie header (server side)
def iter_cookie_pairs(header: str) -> Iterator[tuple[str, str]]:
    """Yield the valid ``(name, value)`` pairs of one ``Cookie`` header value.

    A malformed pair is skipped, the rest of the header is kept; one level of
    DQUOTEs around a value is removed.
    """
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
        if _BAD_REQUEST_VALUE.search(value):
            continue
        yield name, value


def parse_cookie_headers(headers: Iterable[str]) -> dict[str, str]:
    """Merge ``Cookie`` header values; the first occurrence of a name wins."""
    jar: dict[str, str] = {}
    for header in headers:
        for name, value in iter_cookie_pairs(header):
            jar.setdefault(name, value)
    return jar
