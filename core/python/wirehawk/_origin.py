"""Origins that somebody configures: one spelling for all options that take them."""

from __future__ import annotations

import re

from .http.url import URL

__all__ = ["HOST", "canonical_origin", "shown"]

#: A host name, an IPv4 address or an IPv6 one in brackets, and a port. The URL
#: parser allows more in a host ("'", ";", ","); no public host name needs it.
HOST = re.compile(r"(?:[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.?|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?")
#: What the URL parser knows. Others, such as those of browser extensions, have only a name after the scheme.
_WEB = frozenset({"http", "https", "ws", "wss"})
_OTHER = re.compile(r"[a-z][a-z0-9+.-]*://[a-z0-9._-]+(?::[0-9]{1,5})?")


def canonical_origin(text: str) -> str:
    """``text`` as browsers write it in ``Origin``; :class:`ValueError` if it is more or less than one origin.

    Lower case, IDNA and without the scheme's default port. A single ``/`` at the end is dropped.
    """
    scheme, _, rest = text.partition("://")
    if scheme.lower() not in _WEB:
        # (Some other characters have an ASCII one as their lower case.)
        if not text.isascii() or not _OTHER.fullmatch(text.lower()):
            raise ValueError("expected scheme://host[:port]")
        return text.lower()
    url = URL.parse(text, strict=True)  # its error is a ValueError that hides credentials
    if rest.partition("/")[2] or "?" in rest or "#" in rest:
        raise ValueError("expected scheme://host[:port] without path, query and fragment")
    if not HOST.fullmatch(url.netloc):
        raise ValueError("invalid host name")
    return f"{url.scheme}://{url.netloc}"


def shown(text: str) -> str:
    """``text`` as an error may quote it: not if it could hold credentials."""
    return "a text with credentials" if "@" in text else repr(text)
