"""Which paths ``ProxyResponse`` refuses: checked against every way in which a server may read the bytes."""

from __future__ import annotations

import random
import re
from collections.abc import Iterator
from urllib.parse import unquote_to_bytes

import pytest
from wirehawk.http.url import _escape_target
from wirehawk.web.proxy import _DOT_SEGMENT

#: What comes before the last byte of an ASCII character in more bytes than UTF-8 allows, and its high bit.
LEADS = {
    lead[:-1] + bytes([lead[-1] | high]): high
    for high in (0, 1)
    for lead in (b"\xc0", b"\xe0\x80", b"\xf0\x80\x80", b"\xf8\x80\x80\x80", b"\xfc\x80\x80\x80\x80")
}
LOOSE = "L"  # a dot whose last byte is ASCII itself
SEGMENT = re.compile(r"(?:^|(?<=[/\\]))([.L]{1,2})[\x01-\x20]*(?=[/\\;\0]|\Z)")


def readings(path: bytes, at: int = 0) -> Iterator[str]:
    """Every text some decoder makes of ``path``."""
    if at == len(path):
        yield ""
        return
    first = path[at]
    heads = [(chr(first) if first < 0x80 else "?", 1)]
    for lead, high in LEADS.items():
        if path.startswith(lead, at) and at + len(lead) < len(path):
            last = path[at + len(lead)]
            char = chr(high << 6 | last & 0x3F)
            if 0x80 <= last < 0xC0:
                heads.append((char, len(lead) + 1))
            elif last < 0x80 and (high or last < 0x40):
                heads.append((LOOSE if char == "." else char, len(lead) + 1))
    for char, size in heads:
        for rest in readings(path, at + size):
            yield char + rest


def climbs(path: bytes) -> bool:
    return any(found[1] != LOOSE for text in readings(path) for found in SEGMENT.finditer(text))


TOKENS = [b".", b"/", b"\\", b"a", b";", b"\0", b" ", b"\t", b"\xc0", b"\xc1", b"\xe0", b"\x80", b"\x81", b"\xae"]
TOKENS += [b"\xaf", b"\x9c", b"\x1c", b"\xbb", b"\xa0", *LEADS, b"%2e", b"%2F", b"%c0", b"%C1", b"%ae"]


@pytest.mark.parametrize("seed", range(4))
def test_no_reading_of_a_path_has_a_dot_segment(seed):
    rng = random.Random(seed)
    refused = 0
    for _ in range(10_000):
        raw = b"".join(rng.choices(TOKENS, k=rng.randint(1, 7)))
        written = "".join(chr(b) if b == 0x25 or rng.random() < 0.5 else f"%{b:02x}" for b in raw)
        sent = _escape_target(written)
        expected = climbs(unquote_to_bytes(sent))
        assert bool(_DOT_SEGMENT.search(sent)) == expected, sent
        refused += expected
    assert refused > 100


@pytest.mark.parametrize(
    "path",
    [
        "docs/%C0./x",  # "À." in Latin-1
        "%C0%EE/x",  # a name in GBK
        "a/%C3%A9/b",
        ".well-known/x",
        "a/..b/c../...",
        "a.%2e/b",
        "%c1/a",
    ],
)
def test_names_that_are_no_dot_segments(path):
    assert not _DOT_SEGMENT.search(path)


@pytest.mark.parametrize("path", ["a/" + "%20" * 50_000 + "x", "/.." + "%20" * 50_000 + "x", "%c0%2e" * 50_000])
def test_long_paths_take_linear_time(path):
    _DOT_SEGMENT.search(path)  # the test's timeout is the check
