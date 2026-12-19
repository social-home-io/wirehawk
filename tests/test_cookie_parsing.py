"""Request Cookie header parsing (RFC 6265 section 5.4)."""

from __future__ import annotations

import pytest
from wirehawk.web._cookies import iter_cookie_pairs, parse_cookie_headers


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("a=1; b=2", [("a", "1"), ("b", "2")]),
        ("  a = 1 ;b=2;", [("a", "1"), ("b", "2")]),
        ('q="quoted value"', [("q", "quoted value")]),
        ("empty=", [("empty", "")]),
        ("v=a=b", [("v", "a=b")]),  # only the first '=' separates
        ("noequals; a=1", [("a", "1")]),
        ("bad name=1; a=1", [("a", "1")]),  # name must be a token
        ("=1; a=1", [("a", "1")]),
        ("t=1\tb; a=1", [("a", "1")]),  # control character in the value
        ('dq=a"b; a=1', [("a", "1")]),  # stray DQUOTE
        ("nul=\x00; a=1", [("a", "1")]),
        ("utf=caf\u00e9", [("utf", "caf\u00e9")]),  # non-ASCII is passed through
        ("", []),
    ],
)
def test_iter_cookie_pairs(header: str, expected: list[tuple[str, str]]) -> None:
    assert list(iter_cookie_pairs(header)) == expected


def test_first_occurrence_wins_across_headers() -> None:
    assert parse_cookie_headers(["sid=abc; theme=dark", "sid=second; x=1"]) == {
        "sid": "abc",
        "theme": "dark",
        "x": "1",
    }
