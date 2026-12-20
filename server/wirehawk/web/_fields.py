"""RFC 9110 field syntax checks for headers the server is told to send."""

from __future__ import annotations

import re

__all__ = ["is_token", "valid_field_value", "valid_reason"]

#: RFC 9110 5.6.2 token (a field name).
_TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
#: RFC 9110 5.5 field value: visible characters (VCHAR, obs-text), SP / HTAB
#: only between them: no leading or trailing whitespace, no controls. HTTP/2
#: and HTTP/3 drop fields outside this, and a security header must not be
#: lost silently.
_FIELD_VALUE = re.compile(
    r"(?:[\x21-\x7e\xa0-\U0010ffff](?:[\t\x20-\x7e\xa0-\U0010ffff]*[\x21-\x7e\xa0-\U0010ffff])?)?"
)
_ASCII_FIELD_VALUE = re.compile(r"(?:[\x21-\x7e](?:[\t\x20-\x7e]*[\x21-\x7e])?)?")
#: Reason phrase (RFC 9112 4): HTAB, SP, VCHAR, obs-text.
_BAD_REASON = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f]")


def is_token(name: object) -> bool:
    return isinstance(name, str) and _TOKEN.fullmatch(name) is not None


def valid_field_value(value: object, *, ascii_only: bool = False) -> bool:
    """A field value as RFC 9110 5.5 allows (C1 controls excluded); ``ascii_only``: no obs-text."""
    if not isinstance(value, str):
        return False
    return (_ASCII_FIELD_VALUE if ascii_only else _FIELD_VALUE).fullmatch(value) is not None


def valid_reason(reason: object) -> bool:
    return isinstance(reason, str) and _BAD_REASON.search(reason) is None
