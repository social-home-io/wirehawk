"""Validation of charset labels taken from the network (``Content-Type: ...; charset=``)."""

from __future__ import annotations

import codecs
import functools

__all__ = ["text_codec"]

# Python-specific codecs that are not character encodings of HTTP content:
# "undefined" raises on every non-empty input, the escape codecs interpret
# backslash sequences, idna/punycode are host-name encodings.
_NOT_CHARSETS = frozenset({"undefined", "unicode-escape", "raw-unicode-escape", "idna", "punycode"})


@functools.lru_cache(maxsize=64)
def _lookup(label: str) -> str | None:
    try:
        info = codecs.lookup(label)
    except (LookupError, ValueError):  # ValueError: a NUL in the label
        return None
    # Never bytes-to-bytes / str-to-str codecs (base64, zlib, rot13, ...).
    if not getattr(info, "_is_text_encoding", True) or info.name in _NOT_CHARSETS:
        return None
    return info.name


def text_codec(label: str | None) -> str | None:
    """The Python codec name for a charset label, or ``None`` if it is not a usable text encoding."""
    if not label or len(label) > 40 or not label.isascii():
        return None
    return _lookup(label.strip().lower())
